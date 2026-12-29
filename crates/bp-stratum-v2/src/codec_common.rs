// SPDX-License-Identifier: AGPL-3.0-or-later

//! What [`crate::server_codec`] and [`crate::jdp_server_codec`] share: wire
//! primitives, the messages both sub-protocols carry (`SetupConnection`,
//! ext 0x0001 `RequestExtensions`), [`CodecError`] and the frame writers, so
//! each exists once.

use stratum_core::codec_sv2::MessageFrame;
use stratum_core::common_messages_sv2::{
    SetupConnection, SetupConnectionErrorOwned, SetupConnectionSuccessOwned,
};
use stratum_core::extensions_sv2::extensions_negotiation::{
    RequestExtensions as Sv2RequestExtensions, RequestExtensionsErrorOwned,
    RequestExtensionsSuccessOwned,
};
use stratum_core::framing_sv2::framing::SerializedFrame;
use stratum_core::parsers_sv2::{
    AnyMessageOwned, CommonMessagesOwned, ExtensionsNegotiationOwned, ExtensionsOwned, ParserError,
};

use crate::extensions::RequestExtensions;
use crate::noise::{NoiseError, NoiseTcpWriteHalf};
use crate::tokens::Token;

// ── Errors ──────────────────────────────────────────────────────────

/// Codec-layer failures. A message for the other sub-protocol is passed over;
/// a failed conversion closes the connection, as a frame that did not parse
/// does (`may_be_ignored`).
#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    /// Inbound message arrived on the wrong sub-protocol port, e.g. a JDP
    /// frame on the mining listener. Protocol-neutral: both codecs raise it.
    #[error("message type not served on this sub-protocol port: {0:?}")]
    NotForThisSubProtocol(&'static str),
    /// Sv2 wire type → owned-data conversion failure. Typically a
    /// length mismatch on a fixed-size byte field.
    #[error("conversion: {0}")]
    Conversion(String),
}

/// The SV2 name of a message, for the wrong-sub-protocol error.
pub(crate) fn message_name(m: &impl stratum_core::parsers_sv2::IsSv2Message) -> &'static str {
    stratum_core::parsers_sv2::message_type_to_name(m.message_type())
}

impl CodecError {
    /// Wrap any `Debug` conversion failure as [`CodecError::Conversion`].
    pub(crate) fn from_conv<E: core::fmt::Debug>(e: E) -> Self {
        CodecError::Conversion(format!("{e:?}"))
    }
}

/// Outbound-write failure modes, shared by both server tasks.
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    #[error("codec: {0}")]
    Codec(#[from] CodecError),
    #[error("noise io: {0:?}")]
    Io(NoiseError),
}

// ── Inbound frames ──────────────────────────────────────────────────

/// Whether a frame that did not parse is one a peer may send and this side
/// passes over: an extension or message type it does not know (SV2 Protocol
/// Overview/Protocol Extensions). Any other failure is a broken frame. It gets
/// no answer the peer could wait for, so the connection has to close.
pub(crate) fn may_be_ignored(err: &ParserError) -> bool {
    match err {
        ParserError::UnexpectedMessage(_)
        | ParserError::UnknownExtension(_)
        | ParserError::UnexpectedPoolMessage => true,
        ParserError::BadPayloadSize(_)
        | ParserError::BinaryError(_)
        | ParserError::TlvError(_)
        | ParserError::ExtensionError(_)
        | ParserError::PayloadLengthMismatch { .. }
        | ParserError::ChannelBitMismatch { .. } => false,
    }
}

/// SV2 Common/SetupConnection opens a connection, once. The reason to close
/// when a frame breaks that: anything before the setup succeeded, or a second
/// SetupConnection, which would re-decide flags channels were opened under.
/// Shared by the mining and the JDP server.
pub fn setup_order_violation(is_setup: bool, setup_complete: bool) -> Option<&'static str> {
    match (is_setup, setup_complete) {
        (true, true) => Some("a second SetupConnection"),
        (false, false) => Some("a message before SetupConnection.Success"),
        (true, false) | (false, true) => None,
    }
}

// ── Frame writers ───────────────────────────────────────────────────

/// Put a base-protocol message into its SV2 frame and write it.
pub(crate) async fn write_message(
    writer: &mut NoiseTcpWriteHalf,
    message: AnyMessageOwned,
) -> Result<(), WriteError> {
    let frame: MessageFrame<AnyMessageOwned> = message
        .try_into()
        .map_err(|e: ParserError| WriteError::Codec(CodecError::from_conv(e)))?;
    writer.write_frame(frame).await.map_err(WriteError::Io)
}

/// Frame `payload` by hand under `(ext_type, msg_type)` and write it. For
/// messages `stratum-core` has no type for (ext 0x0003): 6-byte header
/// (ext_type LE16 + msg_type + msg_length LE24) + payload.
pub(crate) async fn write_raw_frame(
    writer: &mut NoiseTcpWriteHalf,
    ext_type: u16,
    msg_type: u8,
    payload: Vec<u8>,
) -> Result<(), WriteError> {
    let msg_len = payload.len() as u32;
    if msg_len > 0x00FF_FFFF {
        return Err(WriteError::Codec(CodecError::Conversion(format!(
            "ext 0x{ext_type:04x} payload too large: {} bytes (max 16M-1)",
            payload.len()
        ))));
    }
    let mut bytes = Vec::with_capacity(6 + payload.len());
    bytes.extend_from_slice(&ext_type.to_le_bytes());
    bytes.push(msg_type);
    bytes.push((msg_len & 0xFF) as u8);
    bytes.push(((msg_len >> 8) & 0xFF) as u8);
    bytes.push(((msg_len >> 16) & 0xFF) as u8);
    bytes.extend_from_slice(&payload);
    // `SerializedFrame::from_bytes` re-reads the header just written and
    // refuses a frame whose length field and payload disagree.
    let frame = SerializedFrame::from_bytes(bytes).map_err(|hint| {
        WriteError::Codec(CodecError::Conversion(format!(
            "ext 0x{ext_type:04x} frame: {hint}"
        )))
    })?;
    writer.write_frame(frame).await.map_err(WriteError::Io)
}

// ── Wire primitives ─────────────────────────────────────────────────

pub(crate) fn bytes_to_32(b: &[u8]) -> Result<[u8; 32], CodecError> {
    if b.len() != 32 {
        return Err(CodecError::Conversion(format!(
            "expected 32-byte field, got {}",
            b.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(b);
    Ok(arr)
}

pub(crate) fn token_from_bytes(b: &[u8]) -> Result<Token, CodecError> {
    if b.len() != crate::tokens::TOKEN_LEN {
        return Err(CodecError::Conversion(format!(
            "expected {}-byte token, got {}",
            crate::tokens::TOKEN_LEN,
            b.len()
        )));
    }
    let mut arr = [0u8; crate::tokens::TOKEN_LEN];
    arr.copy_from_slice(b);
    Ok(Token(arr))
}

pub(crate) fn str0255(s: String) -> Result<stratum_core::binary_sv2::Str0255Owned, CodecError> {
    s.try_into().map_err(CodecError::from_conv)
}

// ── Messages both sub-protocols carry ───────────────────────────────

/// `protocol-version-mismatch`: the peer's `SetupConnection` version range
/// does not include [`crate::protocol_version::MIN_PROTOCOL_VERSION`].
/// One constant for both sub-protocols, as it answers the same message.
pub const ERR_PROTOCOL_VERSION_MISMATCH: &str = "protocol-version-mismatch";

/// `unsupported-protocol` — `SetupConnection.protocol` is not the
/// sub-protocol this port serves. Shared for the same reason as
/// [`ERR_PROTOCOL_VERSION_MISMATCH`].
pub const ERR_UNSUPPORTED_PROTOCOL: &str = "unsupported-protocol";

/// Inputs from a deserialized `SetupConnection` frame, narrowed to what the
/// handlers read. The mining and the JDP handler both take it.
#[derive(Clone, Debug)]
pub struct SetupConnectionInput {
    pub protocol: u8,
    pub min_version: u16,
    pub max_version: u16,
    pub flags: u32,
    pub vendor: String,
}

/// Why a `SetupConnection` is refused: the error code and a reason for the log.
/// The `SetupConnection.Error` carries `flags` 0, a condition aside from
/// unsupported flags (SV2 Overview/SetupConnection.Error): neither server
/// refuses a connection over its feature flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupRefusal {
    pub error_code: &'static str,
    pub reason: String,
}

/// The protocol version a `SetupConnection` gets, or why it is refused. The
/// protocol is checked before the version, as SRI's pool and JDS do; `serves`
/// says which `protocol` values this port accepts.
pub fn setup_verdict(
    input: &SetupConnectionInput,
    serves: impl Fn(u8) -> bool,
) -> Result<u16, SetupRefusal> {
    if !serves(input.protocol) {
        return Err(SetupRefusal {
            error_code: ERR_UNSUPPORTED_PROTOCOL,
            reason: format!("protocol {} is not served on this port", input.protocol),
        });
    }
    crate::protocol_version::negotiate_version(input.min_version, input.max_version).ok_or_else(
        || SetupRefusal {
            error_code: ERR_PROTOCOL_VERSION_MISMATCH,
            reason: format!(
                "version range {}–{} does not include {}",
                input.min_version,
                input.max_version,
                crate::protocol_version::MIN_PROTOCOL_VERSION
            ),
        },
    )
}

/// The answer to a `RequestExtensions` (ext 0x0001).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtensionsVerdict {
    /// Every requested extension `offers` accepts; empty for an empty request.
    Success { supported: Vec<u16> },
    /// A non-empty request with none of them offered.
    Error { unsupported: Vec<u16> },
}

/// Split `requested` by `offers`: `Error` only when a non-empty request has
/// nothing this server offers, else `Success` with the offered ones.
pub fn negotiate_extensions(requested: &[u16], offers: impl Fn(u16) -> bool) -> ExtensionsVerdict {
    let (supported, unsupported): (Vec<u16>, Vec<u16>) =
        requested.iter().copied().partition(|&ext| offers(ext));
    if supported.is_empty() && !requested.is_empty() {
        ExtensionsVerdict::Error { unsupported }
    } else {
        ExtensionsVerdict::Success { supported }
    }
}

/// Makes a `SetupConnection` payload with a non-ASCII `vendor` pass the parser,
/// and returns that vendor. `STR0_255` allows printable ASCII only, but the
/// NerdOCTAXE-γ and NerdHaxe-γ firmware sends its device name, and the pool
/// uses the field for nothing but the recorded user agent. Every other field
/// keeps the rule, and so does a vendor that is not UTF-8.
pub(crate) fn admit_non_ascii_vendor(payload: &mut [u8]) -> Option<String> {
    // protocol U8, min_version U16, max_version U16, flags U32
    const ENDPOINT_HOST: usize = 9;
    let host_len = usize::from(*payload.get(ENDPOINT_HOST)?);
    // endpoint_host with its length byte, endpoint_port U16
    let vendor_at = ENDPOINT_HOST + 1 + host_len + 2;
    let vendor_len = usize::from(*payload.get(vendor_at)?);
    let bytes = payload.get_mut(vendor_at + 1..vendor_at + 1 + vendor_len)?;
    if bytes.is_ascii() {
        return None;
    }
    let vendor = std::str::from_utf8(bytes).ok()?.to_string();
    for byte in bytes.iter_mut().filter(|b| !b.is_ascii()) {
        *byte = b'?';
    }
    Some(vendor)
}

pub(crate) fn decode_setup_connection(m: SetupConnection<'_>) -> SetupConnectionInput {
    SetupConnectionInput {
        protocol: m.protocol.into(),
        min_version: m.min_version,
        max_version: m.max_version,
        flags: m.flags,
        vendor: m.vendor.as_str().to_string(),
    }
}

pub(crate) fn decode_request_extensions(m: Sv2RequestExtensions<'_>) -> RequestExtensions {
    RequestExtensions {
        request_id: m.request_id,
        requested_extensions: m.requested_extensions.into_inner(),
    }
}

pub(crate) fn setup_connection_success(used_version: u16, flags: u32) -> AnyMessageOwned {
    AnyMessageOwned::Common(CommonMessagesOwned::SetupConnectionSuccess(
        SetupConnectionSuccessOwned {
            used_version,
            flags,
        },
    ))
}

pub(crate) fn setup_connection_error(
    flags: u32,
    error_code: String,
) -> Result<AnyMessageOwned, CodecError> {
    Ok(AnyMessageOwned::Common(
        CommonMessagesOwned::SetupConnectionError(SetupConnectionErrorOwned {
            flags,
            error_code: str0255(error_code)?,
        }),
    ))
}

pub(crate) fn request_extensions_success(
    request_id: u16,
    supported_extensions: Vec<u16>,
) -> Result<AnyMessageOwned, CodecError> {
    Ok(AnyMessageOwned::Extensions(
        ExtensionsOwned::ExtensionsNegotiation(
            ExtensionsNegotiationOwned::RequestExtensionsSuccess(RequestExtensionsSuccessOwned {
                request_id,
                supported_extensions: supported_extensions
                    .try_into()
                    .map_err(CodecError::from_conv)?,
            }),
        ),
    ))
}

pub(crate) fn request_extensions_error(
    request_id: u16,
    unsupported_extensions: Vec<u16>,
    required_extensions: Vec<u16>,
) -> Result<AnyMessageOwned, CodecError> {
    Ok(AnyMessageOwned::Extensions(
        ExtensionsOwned::ExtensionsNegotiation(ExtensionsNegotiationOwned::RequestExtensionsError(
            RequestExtensionsErrorOwned {
                request_id,
                unsupported_extensions: unsupported_extensions
                    .try_into()
                    .map_err(CodecError::from_conv)?,
                required_extensions: required_extensions
                    .try_into()
                    .map_err(CodecError::from_conv)?,
            },
        )),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_core::binary_sv2::from_bytes;

    /// A `SetupConnection` payload with these string fields, written by hand:
    /// `STR0_255` itself refuses to carry a non-ASCII byte.
    fn setup_payload(host: &[u8], vendor: &[u8], firmware: &[u8]) -> Vec<u8> {
        let mut payload = vec![0, 2, 0, 2, 0, 0, 0, 0, 0];
        let mut text = |field: &[u8], port: &[u8]| {
            payload.push(field.len() as u8);
            payload.extend_from_slice(field);
            payload.extend_from_slice(port);
        };
        text(host, &3333u16.to_le_bytes());
        text(vendor, &[]);
        text(b"BM1370", &[]);
        text(firmware, &[]);
        text(b"dev-1", &[]);
        payload
    }

    #[test]
    fn a_non_ascii_vendor_is_admitted_and_returned_as_sent() {
        let vendor = "NerdOCTAXE-γ";
        let original = setup_payload(b"pool.example", vendor.as_bytes(), b"v1.0");
        assert!(
            from_bytes::<SetupConnection>(&mut original.clone()).is_err(),
            "precondition: the parser refuses the vendor"
        );

        let mut payload = original.clone();
        assert_eq!(
            admit_non_ascii_vendor(&mut payload).as_deref(),
            Some(vendor)
        );
        let parsed: SetupConnection = from_bytes(&mut payload).expect("parses");
        assert_eq!(parsed.vendor.as_str(), "NerdOCTAXE-??");
        assert_eq!(parsed.endpoint_host.as_str(), "pool.example");
        assert_eq!(parsed.endpoint_port, 3333);
        assert_eq!(parsed.firmware.as_str(), "v1.0");
        assert_eq!(parsed.device_id.as_str(), "dev-1");
    }

    /// Anything but a UTF-8 vendor with a non-ASCII character is left as it
    /// is, for the parser to judge.
    #[test]
    fn everything_but_a_non_ascii_vendor_is_left_to_the_parser() {
        let refused = [
            setup_payload("pööl".as_bytes(), b"bitaxe", b"v1.0"),
            setup_payload(b"pool", b"bitaxe", "v1.0-γ".as_bytes()),
            setup_payload(b"pool", &[0xFF, 0xFE], b"v1.0"),
            setup_payload(b"pool", b"bit\naxe", b"v1.0"),
        ];
        let accepted = setup_payload(b"pool", b"bitaxe", b"v1.0");
        for (payload, parses) in refused
            .iter()
            .map(|p| (p, false))
            .chain([(&accepted, true)])
        {
            let mut admitted = payload.clone();
            assert_eq!(admit_non_ascii_vendor(&mut admitted), None);
            assert_eq!(&admitted, payload, "must not be rewritten");
            assert_eq!(from_bytes::<SetupConnection>(&mut admitted).is_ok(), parses);
        }
    }

    /// The lengths are the peer's: a payload cut anywhere is left alone.
    #[test]
    fn a_truncated_setup_connection_does_not_panic() {
        let full = setup_payload(b"pool", "NerdHaxe-γ".as_bytes(), b"v1.0");
        let vendor_end = 9 + 1 + 4 + 2 + 1 + "NerdHaxe-γ".len();
        for len in 0..vendor_end {
            assert_eq!(
                admit_non_ascii_vendor(&mut full[..len].to_vec()),
                None,
                "{len}"
            );
        }
    }

    fn setup(protocol: u8, min_version: u16, max_version: u16) -> SetupConnectionInput {
        SetupConnectionInput {
            protocol,
            min_version,
            max_version,
            flags: 0,
            vendor: String::new(),
        }
    }

    /// The protocol is checked before the version: a request wrong on both
    /// counts is refused as `unsupported-protocol`.
    #[test]
    fn setup_verdict_checks_the_protocol_before_the_version() {
        let serves_mining = |protocol: u8| protocol == 0;
        assert_eq!(setup_verdict(&setup(0, 2, 2), serves_mining), Ok(2));
        assert_eq!(
            setup_verdict(&setup(0, 3, 3), serves_mining)
                .unwrap_err()
                .error_code,
            ERR_PROTOCOL_VERSION_MISMATCH
        );
        assert_eq!(
            setup_verdict(&setup(1, 2, 2), serves_mining)
                .unwrap_err()
                .error_code,
            ERR_UNSUPPORTED_PROTOCOL
        );
        assert_eq!(
            setup_verdict(&setup(1, 3, 3), serves_mining)
                .unwrap_err()
                .error_code,
            ERR_UNSUPPORTED_PROTOCOL
        );
    }

    /// `Error` only for a non-empty request with nothing offered; otherwise
    /// `Success` with the offered extensions, in request order.
    #[test]
    fn negotiate_extensions_errs_only_when_nothing_requested_is_offered() {
        let offers = |ext: u16| ext == 2 || ext == 3;
        assert_eq!(
            negotiate_extensions(&[], offers),
            ExtensionsVerdict::Success { supported: vec![] }
        );
        assert_eq!(
            negotiate_extensions(&[3, 9, 2], offers),
            ExtensionsVerdict::Success {
                supported: vec![3, 2]
            }
        );
        assert_eq!(
            negotiate_extensions(&[9, 8], offers),
            ExtensionsVerdict::Error {
                unsupported: vec![9, 8]
            }
        );
    }
}
