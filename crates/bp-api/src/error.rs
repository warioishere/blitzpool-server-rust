// SPDX-License-Identifier: AGPL-3.0-or-later

//! Uniform JSON error body `{"code", "message"}` for every endpoint. The UI
//! maps `code` to localised text, so the code strings must stay stable.
//! [`ApiError::LoginRequired`] alone answers `{"error": "login required"}`,
//! the body the UI's session sidecar sends and the UI's login prompt keys on.

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;

/// Uniform error type — every controller returns `Result<T, ApiError>`.
/// The IntoResponse impl assembles the JSON envelope and the matching
/// status code.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("not found")]
    NotFound,
    #[error("bad request: {0}")]
    BadRequest(&'static str),
    #[error("invalid address")]
    InvalidAddress,
    #[error("invalid query param: {0}")]
    InvalidQuery(&'static str),
    #[error("group-service: {code}")]
    GroupService {
        code: &'static str,
        status: StatusCode,
    },
    #[error("invitation-service: {code}")]
    Invitation {
        code: &'static str,
        status: StatusCode,
    },
    #[error("join-request-service: {code}")]
    JoinRequest {
        code: &'static str,
        status: StatusCode,
    },
    #[error("blockparty-service: {code}")]
    Blockparty {
        code: &'static str,
        status: StatusCode,
    },
    #[error("database error: {0}")]
    Db(#[from] bp_db::DbError),
    #[error("live-state read: {0}")]
    LiveRead(#[from] bp_client_live::LiveReadError),
    #[error("engine error: {0}")]
    PplnsEngine(#[from] bp_pplns_engine::engine::EngineError),
    #[error("group-solo engine: {0}")]
    GroupSoloEngine(#[from] bp_group_solo_engine::engine::EngineError),
    #[error("rpc: {0}")]
    Rpc(#[from] bp_bitcoin::RpcError),
    #[error("upstream service unavailable: {0}")]
    Unavailable(&'static str),
    /// No address token for the address the request acts on.
    #[error("login required")]
    LoginRequired,
    #[error("internal error: {0}")]
    Internal(String),
}

impl ApiError {
    /// Stable wire-code returned in the JSON envelope.
    pub fn code(&self) -> &str {
        match self {
            Self::NotFound => "not-found",
            Self::BadRequest(_) => "bad-request",
            Self::InvalidAddress => "invalid-address",
            Self::InvalidQuery(_) => "invalid-query",
            Self::GroupService { code, .. }
            | Self::Invitation { code, .. }
            | Self::JoinRequest { code, .. }
            | Self::Blockparty { code, .. } => code,
            Self::Db(_)
            | Self::LiveRead(_)
            | Self::PplnsEngine(_)
            | Self::GroupSoloEngine(_)
            | Self::Internal(_) => "internal-error",
            Self::Rpc(_) | Self::Unavailable(_) => "upstream-unavailable",
            Self::LoginRequired => "login-required",
        }
    }

    pub(crate) fn status(&self) -> StatusCode {
        match self {
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::BadRequest(_) | Self::InvalidAddress | Self::InvalidQuery(_) => {
                StatusCode::BAD_REQUEST
            }
            Self::GroupService { status, .. }
            | Self::Invitation { status, .. }
            | Self::JoinRequest { status, .. }
            | Self::Blockparty { status, .. } => *status,
            Self::Db(_)
            | Self::LiveRead(_)
            | Self::PplnsEngine(_)
            | Self::GroupSoloEngine(_)
            | Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Rpc(_) | Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::LoginRequired => StatusCode::UNAUTHORIZED,
        }
    }
}

/// Serve the durable half of a response when Redis is merely unreachable,
/// so a Redis blip is not a full read-API outage. `NotConfigured` is NOT
/// degraded: a process without a Redis handle is misconfigured and must fail
/// loudly instead of reporting a pool with no hashrate.
pub fn or_degraded<T>(
    result: Result<T, bp_client_live::LiveReadError>,
    fallback: impl FnOnce() -> T,
) -> Result<T, ApiError> {
    match result {
        Ok(v) => Ok(v),
        Err(e @ bp_client_live::LiveReadError::NotConfigured) => Err(ApiError::LiveRead(e)),
        Err(e) => {
            tracing::warn!(
                target: "bp_api",
                error = %e,
                "live store unavailable; serving the durable half of the response"
            );
            Ok(fallback())
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ErrorBody<'a> {
    code: &'a str,
    message: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let Self::LoginRequired = self {
            let body = serde_json::json!({ "error": "login required" });
            return (StatusCode::UNAUTHORIZED, Json(body)).into_response();
        }
        let status = self.status();
        // A server error's detail stays in the log: it can name tables,
        // queries or hosts. The client gets the stable code.
        let message = if status.is_server_error() {
            self.code().to_string()
        } else {
            self.to_string()
        };
        let body = ErrorBody {
            code: self.code(),
            message,
        };
        if status.is_server_error() {
            tracing::warn!(target: "bp_api", code = %body.code, error = %self,
                "endpoint returned server error");
        }
        (status, Json(body)).into_response()
    }
}

/// Map `bp_group_mgmt_engine::GroupServiceError` to an `ApiError`. The
/// service errors carry their own code; this additionally picks the right
/// HTTP status so the UI sees 403/404/409 instead of always 500.
impl From<bp_group_mgmt_engine::GroupServiceError> for ApiError {
    fn from(e: bp_group_mgmt_engine::GroupServiceError) -> Self {
        use bp_group_mgmt_engine::GroupServiceError as G;
        let code = e.code();
        let status = match e {
            G::MissingToken | G::InvalidToken => StatusCode::UNAUTHORIZED,
            G::EmailNotVerified => StatusCode::FORBIDDEN,
            G::NotFound | G::NotMember => StatusCode::NOT_FOUND,
            G::CreatorCannotBeRemoved
            | G::MemberStillActive { .. }
            | G::NameTaken
            | G::AddressInGroup
            | G::AddressInBlockparty
            | G::AlreadyMember
            | G::GroupFull
            | G::AlreadyCreator => StatusCode::CONFLICT,
            G::InvalidName
            | G::InvalidAddress
            | G::InvalidInterval
            | G::InvalidPreset
            | G::InvalidTimezone
            | G::InvalidBonus
            | G::InvalidMaxMembers
            | G::IncompleteSchedule => StatusCode::BAD_REQUEST,
            G::Db(_) | G::Token(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError::GroupService { code, status }
    }
}

/// Map `bp_blockparty_engine::BlockpartyServiceError` to an `ApiError`.
/// Wire codes pass through verbatim; the HTTP status comes from the
/// variant discriminant so 400/401/403/404/409/500 land correctly.
impl From<bp_blockparty_engine::BlockpartyServiceError> for ApiError {
    fn from(e: bp_blockparty_engine::BlockpartyServiceError) -> Self {
        use bp_blockparty_engine::BlockpartyServiceError as B;
        let code = e.code();
        let status = match e {
            B::MissingToken | B::InvalidToken | B::MissingMemberToken | B::InvalidMemberToken => {
                StatusCode::UNAUTHORIZED
            }
            B::MemberNotConfirmed | B::DissolveCooldown | B::EmailNotVerified => {
                StatusCode::FORBIDDEN
            }
            B::NotFound | B::NotMember => StatusCode::NOT_FOUND,
            B::NameTaken
            | B::AdminAddressTaken
            | B::AddressInBlockparty
            | B::AddressInPplnsGroup
            | B::AdminCannotRejoin
            | B::AdminCannotBeRemoved
            | B::NotEditable
            | B::SplitChanged
            | B::BlockpartyFull
            | B::InvalidState => StatusCode::CONFLICT,
            B::InvalidName
            | B::InvalidAddress
            | B::InvalidPercent
            | B::InvalidSplitsSum
            | B::NoMembers => StatusCode::BAD_REQUEST,
            B::Db(_) | B::Token(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError::Blockparty { code, status }
    }
}

#[cfg(test)]
mod degrade_tests {
    use super::*;
    use bp_client_live::LiveReadError;

    /// A missing Redis handle fails loudly instead of degrading.
    #[test]
    fn a_missing_handle_is_not_degraded() {
        let out = or_degraded(Err::<f64, _>(LiveReadError::NotConfigured), || 0.0);
        let err = out.expect_err("must surface");
        assert_eq!(err.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// A transient Redis fault serves the fallback instead of failing.
    #[test]
    fn transient_faults_serve_the_fallback() {
        let timeout = LiveReadError::Timeout(std::time::Duration::from_secs(5));
        assert_eq!(
            or_degraded(Err::<f64, _>(timeout), || 0.0).expect("degraded"),
            0.0
        );

        let redis: redis::RedisError = (redis::ErrorKind::Io, "connection reset").into();
        assert_eq!(
            or_degraded(Err::<f64, _>(LiveReadError::Redis(redis)), || 0.0).expect("degraded"),
            0.0
        );
    }

    #[test]
    fn success_passes_through_untouched() {
        assert_eq!(
            or_degraded(Ok::<f64, LiveReadError>(42.0), || 0.0).unwrap(),
            42.0
        );
    }
}

#[cfg(test)]
mod body_tests {
    use super::*;

    async fn body_of(err: ApiError) -> serde_json::Value {
        let resp = err.into_response();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// A server error answers with its code, never the detail behind it; a
    /// client error keeps its message.
    #[tokio::test]
    async fn a_server_error_hides_its_detail_and_a_client_error_keeps_it() {
        let internal = body_of(ApiError::Internal("relation \"x\" does not exist".into())).await;
        assert_eq!(internal["message"], "internal-error");
        assert!(!internal.to_string().contains("relation"));

        let bad = body_of(ApiError::BadRequest("amount must be positive")).await;
        assert_eq!(bad["message"], "bad request: amount must be positive");
    }
}

#[cfg(test)]
mod verification_gate_tests {
    use super::*;
    use crate::controllers::{groups::jr_to_api_error, invitation::invitation_to_api_error};

    /// The four onboarding refusals of an address with neither a confirmed
    /// email nor a signature proof map to one answer, Team and Blockparty alike.
    #[test]
    fn every_unverified_address_refusal_maps_to_the_same_answer() {
        let refusals = [
            ApiError::from(bp_group_mgmt_engine::GroupServiceError::EmailNotVerified),
            invitation_to_api_error(bp_group_mgmt_engine::InvitationServiceError::EmailNotVerified),
            jr_to_api_error(bp_group_mgmt_engine::JoinRequestServiceError::EmailNotVerified),
            ApiError::from(bp_blockparty_engine::BlockpartyServiceError::EmailNotVerified),
        ];
        for refusal in refusals {
            assert_eq!(refusal.code(), "email-not-verified");
            assert_eq!(refusal.into_response().status(), StatusCode::FORBIDDEN);
        }
    }
}
