{-# LANGUAGE DerivingVia #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# OPTIONS_GHC -Wno-orphans #-}

module Test.Properties where

import Control.Monad (guard)
import Data.ByteString.Char8 qualified as SBSC
import Data.Functor ((<&>))
import Data.Int (Int64)
import Data.Maybe (fromJust)
import Data.Text qualified as Text
import Data.Text.Display (Display (..), display)
import Data.Time
import Data.Word (Word32)
import Sel.HMAC.SHA256 qualified as HMAC
import System.IO.Unsafe (unsafeDupablePerformIO)
import Test.Tasty
import Test.Tasty.QuickCheck

import OTP.Commons
import OTP.HOTP qualified as HOTP
import OTP.TOTP qualified as TOTP

spec :: TestTree
spec =
  testGroup
    "Properties"
    [ digitNumberProperty
    , timePeriodProperty
    ]

-- Properties

digitNumberProperty :: TestTree
digitNumberProperty = testProperty "Digit parameter determines the length of the output" $
  property $ \(arbitraryDigits, key, ArbitraryTime timestamp) ->
    let period = 30
        ArbitraryDigits digits = arbitraryDigits
        totp =
          TOTP.totpSHA1
            (getKey key)
            timestamp
            period
            digits
        expectedLength = digitsToWord32 digits
        actualLength = totp.digits
     in expectedLength === actualLength

timePeriodProperty :: TestTree
timePeriodProperty = testProperty "A code stays stable within a time frame with the same key & digit parameters" $
  property $ \(Key key, ArbitraryDigits digits, SeparationTime separationTime, ArbitraryTime signtime) ->
    let period = fromIntegral @Int64 @NominalDiffTime separationTime
        validUntil = addUTCTime period signtime
        checktime = addUTCTime (negate $ period / 2) validUntil
        totp =
          TOTP.totpSHA1
            key
            signtime
            period
            digits
        signCounter = totpCounter signtime period
        checkCounters = totpCounterRange (1, 0) checktime period
        checkCodes = fmap (\c -> HOTP.hotpSHA1 key c digits) checkCounters
     in counterexample
          ( Text.unpack $
              mconcat
                [ "Time: "
                , display signtime
                , ", Separation time (tested period): "
                , display period
                , ", Valid until: "
                , display validUntil
                , ", Time tested: "
                , display checktime
                , ", Code tested: "
                , display totp
                , ", Codes checked against: "
                , display checkCodes
                , ", Counter at generation: "
                , display signCounter
                , ", Counters checked for: "
                , display checkCounters
                ]
          )
          ( TOTP.totpSHA1Check
              key
              (1, 0)
              checktime
              period
              digits
              (display totp)
          )

newtype ArbitraryDigits = ArbitraryDigits Digits
  deriving (Eq, Show) via Digits

instance Arbitrary ArbitraryDigits where
  arbitrary = ArbitraryDigits . fromJust . mkDigits . fromIntegral @Int @Word32 <$> chooseInt (6, 9)

newtype Key = Key {getKey :: HMAC.AuthenticationKey}
  deriving newtype (Eq, Ord)

-- This instance deliberately exposes the actual value of the key so that
-- failing tests will return more information. This is safe because the 'Key'
-- type is local to this testing module and is only used to generate random
-- test keys for property tests.
instance Show Key where
  show (Key key) = SBSC.unpack $ HMAC.unsafeAuthenticationKeyToHexByteString key

instance Arbitrary Key where
  arbitrary = pure $ Key $ unsafeDupablePerformIO HMAC.newAuthenticationKey

-- | A separation time is a period in which we test the validity of a code.
newtype SeparationTime = SeparationTime Int64
  deriving (Eq, Show, Ord, Num, Enum, Real, Integral) via Int64

instance Arbitrary SeparationTime where
  arbitrary =
    chooseInt (1, 30)
      <&> fromIntegral @Int @Int64
      <&> SeparationTime
  shrink (SeparationTime time) = do
    t' <- shrink time
    guard (t' >= 1)
    pure $ SeparationTime t'

instance Display UTCTime where
  displayBuilder = displayBuilder . formatTime defaultTimeLocale "%F %T"

instance Display NominalDiffTime where
  displayBuilder = displayBuilder . show

newtype ArbitraryTime = ArbitraryTime UTCTime
  deriving (Eq, Show, Ord, Display) via UTCTime

instance Arbitrary ArbitraryTime where
  arbitrary = do
    -- Every month has a day 28.
    day <- fromGregorian <$> choose (1800, 2100) <*> choose (1, 12) <*> choose (1, 28)
    -- Never use leap seconds for property-based tests.
    seconds <- chooseInteger (0, 86399)
    subsecondDigits <- chooseInt (0, 9)
    subseconds <- chooseInteger (0, 10 ^ subsecondDigits - 1)
    let nanoseconds = seconds * 10 ^ (9 :: Int) + subseconds * 10 ^ (9 - subsecondDigits)
    pure $ ArbitraryTime $ UTCTime day (picosecondsToDiffTime (nanoseconds * 1000))
