// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use sui_sdk_types::Digest;

#[derive(Debug, thiserror::Error)]
#[error("checkpoint {what} bytes are malformed at byte {offset}")]
pub struct DecodeError {
    what: &'static str,
    offset: usize,
}

impl DecodeError {
    pub(super) fn offset(&self) -> usize {
        self.offset
    }
}

pub(super) struct Reader<'a> {
    what: &'static str,
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    pub(super) fn new(what: &'static str, bytes: &'a [u8]) -> Self {
        Self {
            what,
            bytes,
            offset: 0,
        }
    }

    pub(super) fn offset(&self) -> usize {
        self.offset
    }

    pub(super) fn error_at(&self, offset: usize) -> DecodeError {
        DecodeError {
            what: self.what,
            offset,
        }
    }

    pub(super) fn take<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let taken = self
            .offset
            .checked_add(N)
            .and_then(|end| self.bytes.get(self.offset..end))
            .and_then(|bytes| <[u8; N]>::try_from(bytes).ok())
            .ok_or(self.error_at(self.offset))?;
        self.offset += N;
        Ok(taken)
    }

    pub(super) fn u64(&mut self) -> Result<u64, DecodeError> {
        self.take().map(u64::from_le_bytes)
    }

    pub(super) fn option_tag(&mut self) -> Result<bool, DecodeError> {
        let offset = self.offset;
        match self.take::<1>()? {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(self.error_at(offset)),
        }
    }

    pub(super) fn digest(&mut self) -> Result<Digest, DecodeError> {
        let offset = self.offset;
        let [length] = self.take::<1>()?;
        if usize::from(length) != Digest::LENGTH {
            return Err(self.error_at(offset));
        }
        self.take().map(Digest::new)
    }

    pub(super) fn uleb128(&mut self) -> Result<u32, DecodeError> {
        let offset = self.offset;
        let mut value = 0u64;
        for shift in (0..32).step_by(7) {
            let [byte] = self.take::<1>()?;
            let digit = byte & 0x7f;
            value |= u64::from(digit) << shift;
            if digit == byte {
                return (shift == 0 || digit != 0)
                    .then(|| u32::try_from(value).ok())
                    .flatten()
                    .ok_or(self.error_at(offset));
            }
        }
        Err(self.error_at(offset))
    }

    pub(super) fn length(&mut self) -> Result<usize, DecodeError> {
        let offset = self.offset;
        let length = self.uleb128()?;
        usize::try_from(length)
            .ok()
            .filter(|length| *length <= bcs::MAX_SEQUENCE_LENGTH)
            .ok_or(self.error_at(offset))
    }

    pub(super) fn skip_bytes(&mut self) -> Result<(), DecodeError> {
        let offset = self.offset;
        let length = self.length()?;
        self.offset = self
            .offset
            .checked_add(length)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(self.error_at(offset))?;
        Ok(())
    }

    pub(super) fn sequence<T>(
        &mut self,
        mut item: impl FnMut(&mut Self) -> Result<T, DecodeError>,
    ) -> Result<Vec<T>, DecodeError> {
        let length = self.length()?;
        (0..length).map(|_| item(self)).collect()
    }

    pub(super) fn finish(self) -> Result<(), DecodeError> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(self.error_at(self.offset))
        }
    }
}
