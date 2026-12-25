//! The routes' extractors: `axum`'s JSON body, path and query, whose rejections are the
//! contract's `ErrorResponse` rather than plain text.

use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::Response;
use serde::de::DeserializeOwned;
use sw_kernel::{Code, Reason, Refusal};

use crate::errors;

/// The largest body a route reads.
pub(crate) const MAX_REQUEST_BODY: usize = 8 << 20;

/// The extractors' reasons.
pub mod reason {
    use sw_kernel::Reason;

    /// A body that is not the operation's JSON.
    pub const SW_REQUEST_BODY: Reason = Reason::new("SW_REQUEST_BODY");
    /// A body over the size one request may be, whatever is in it.
    pub const SW_REQUEST_BODY_LIMIT: Reason = Reason::new("SW_REQUEST_BODY_LIMIT");
    /// A path segment of the wrong form.
    pub const SW_REQUEST_PATH: Reason = Reason::new("SW_REQUEST_PATH");
    /// A query the operation does not take.
    pub const SW_REQUEST_QUERY: Reason = Reason::new("SW_REQUEST_QUERY");
}

fn bad_request(reason: Reason, message: String) -> Response {
    errors::raw(
        StatusCode::BAD_REQUEST,
        &Refusal::new(Code::Failed, reason, message),
    )
}

/// The refusal of a body over [`MAX_REQUEST_BODY`]: it says the size, since the client that sent
/// a file inside the arguments has nothing wrong with its JSON.
pub(crate) fn body_too_large() -> Refusal {
    Refusal::new(
        Code::Failed,
        reason::SW_REQUEST_BODY_LIMIT,
        format!(
            "the request body is over the {} MiB one request may hold",
            MAX_REQUEST_BODY >> 20
        ),
    )
}

/// A JSON body.
#[derive(Debug)]
pub struct Json<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Json<T> {
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(request, state).await {
            Ok(axum::Json(value)) => Ok(Json(value)),
            Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
                Err(errors::raw(StatusCode::BAD_REQUEST, &body_too_large()))
            }
            Err(rejection) => Err(bad_request(reason::SW_REQUEST_BODY, rejection.body_text())),
        }
    }
}

/// A path segment.
#[derive(Debug)]
pub struct Path<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned + Send> FromRequestParts<S> for Path<T> {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match axum::extract::Path::<T>::from_request_parts(parts, state).await {
            Ok(axum::extract::Path(value)) => Ok(Path(value)),
            Err(rejection) => Err(bad_request(reason::SW_REQUEST_PATH, rejection.body_text())),
        }
    }
}

/// A query.
#[derive(Debug)]
pub struct Query<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequestParts<S> for Query<T> {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match axum::extract::Query::<T>::from_request_parts(parts, state).await {
            Ok(axum::extract::Query(value)) => Ok(Query(value)),
            Err(rejection) => Err(bad_request(reason::SW_REQUEST_QUERY, rejection.body_text())),
        }
    }
}
