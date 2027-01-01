//! The closed table of what the gateway forwards.

use reqwest::Method;

/// Where the product serves the discovery document its apps read. It is answered by the gateway
/// itself ([`crate::SignInGateway::discovery`]), not forwarded.
pub const GATEWAY_DISCOVERY_PATH: &str = "/.well-known/openid-configuration";

/// `POST /oauth2/token`, the route whose `grant_type` is checked before forwarding.
pub(super) const TOKEN_PATH: &str = "/oauth2/token";

/// The part of the app's request a route takes. Any other part is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RouteInput {
    /// An `application/x-www-form-urlencoded` body.
    Form,
    /// An `application/json` body; some routes also accept none.
    Json,
    /// The query string.
    Query,
    /// Headers only.
    Nothing,
}

/// One route the gateway forwards. LoginFlow serves it at the same method and path.
#[derive(Debug, PartialEq, Eq)]
pub struct GatewayRoute {
    method: Method,
    path: &'static str,
    pub(super) input: RouteInput,
}

/// Everything else is refused. `introspect` and `client_credentials` belong to machine keys,
/// `authorize` and `end-session` to the browser at LoginFlow's own address. After the session
/// routes, the person's own account: what `loginflow_auth` calls with the person's DPoP-bound
/// token.
static ROUTES: [GatewayRoute; 37] = [
    GatewayRoute::new(Method::GET, "/oauth2/jwks", RouteInput::Nothing),
    GatewayRoute::new(Method::POST, TOKEN_PATH, RouteInput::Form),
    GatewayRoute::new(Method::GET, "/oauth2/login-options", RouteInput::Query),
    GatewayRoute::new(Method::POST, "/oauth2/revoke", RouteInput::Form),
    GatewayRoute::new(Method::POST, "/oauth2/device-logout", RouteInput::Form),
    GatewayRoute::new(
        Method::POST,
        "/oauth2/logout-everywhere",
        RouteInput::Nothing,
    ),
    GatewayRoute::new(Method::GET, "/oauth2/organizations", RouteInput::Nothing),
    GatewayRoute::new(Method::GET, "/oauth2/userinfo", RouteInput::Nothing),
    GatewayRoute::new(Method::POST, "/oauth2/userinfo", RouteInput::Nothing),
    GatewayRoute::new(
        Method::POST,
        "/oauth2/authorize-challenge",
        RouteInput::Form,
    ),
    GatewayRoute::new(
        Method::POST,
        "/v1/public/auth/request-account-recovery",
        RouteInput::Json,
    ),
    GatewayRoute::new(Method::POST, "/v1/user/change-password", RouteInput::Json),
    GatewayRoute::new(Method::GET, "/v1/user/passkeys", RouteInput::Nothing),
    GatewayRoute::new(
        Method::POST,
        "/v1/user/passkeys/enroll/start",
        RouteInput::Json,
    ),
    GatewayRoute::new(
        Method::POST,
        "/v1/user/passkeys/enroll/finish",
        RouteInput::Json,
    ),
    GatewayRoute::new(Method::PATCH, "/v1/user/passkeys/{id}", RouteInput::Json),
    GatewayRoute::new(
        Method::DELETE,
        "/v1/user/passkeys/{id}",
        RouteInput::Nothing,
    ),
    GatewayRoute::new(Method::GET, "/v1/user/totp/status", RouteInput::Nothing),
    GatewayRoute::new(Method::POST, "/v1/user/totp/setup", RouteInput::Json),
    GatewayRoute::new(Method::POST, "/v1/user/totp/verify-setup", RouteInput::Json),
    GatewayRoute::new(Method::POST, "/v1/user/totp/disable", RouteInput::Json),
    GatewayRoute::new(
        Method::POST,
        "/v1/user/totp/recovery-codes",
        RouteInput::Json,
    ),
    GatewayRoute::new(
        Method::POST,
        "/v1/user/device-qr/{request_id}/details",
        RouteInput::Json,
    ),
    GatewayRoute::new(
        Method::POST,
        "/v1/user/device-qr/{request_id}/approve",
        RouteInput::Json,
    ),
    GatewayRoute::new(
        Method::POST,
        "/v1/user/device-qr/{request_id}/deny",
        RouteInput::Json,
    ),
    GatewayRoute::new(
        Method::GET,
        "/v1/user/device-push/pending",
        RouteInput::Nothing,
    ),
    GatewayRoute::new(
        Method::POST,
        "/v1/user/device-push/{request_id}/approve",
        RouteInput::Json,
    ),
    GatewayRoute::new(
        Method::POST,
        "/v1/user/device-push/{request_id}/deny",
        RouteInput::Json,
    ),
    GatewayRoute::new(Method::GET, "/v1/app/members", RouteInput::Query),
    GatewayRoute::new(
        Method::GET,
        "/v1/app/members/grantable-roles",
        RouteInput::Query,
    ),
    GatewayRoute::new(
        Method::POST,
        "/v1/app/members/invitations",
        RouteInput::Json,
    ),
    GatewayRoute::new(
        Method::POST,
        "/v1/app/members/{principal_id}/assignments",
        RouteInput::Json,
    ),
    GatewayRoute::new(
        Method::DELETE,
        "/v1/app/members/assignments/{assignment_id}",
        RouteInput::Nothing,
    ),
    GatewayRoute::new(Method::POST, "/v1/app/email-change", RouteInput::Json),
    GatewayRoute::new(
        Method::POST,
        "/v1/app/email-change/confirm",
        RouteInput::Json,
    ),
    GatewayRoute::new(Method::GET, "/v1/app/profile", RouteInput::Nothing),
    GatewayRoute::new(Method::PATCH, "/v1/app/profile", RouteInput::Json),
];

impl GatewayRoute {
    const fn new(method: Method, path: &'static str, input: RouteInput) -> Self {
        Self {
            method,
            path,
            input,
        }
    }

    /// Every route the gateway forwards.
    pub fn all() -> &'static [GatewayRoute] {
        &ROUTES
    }

    /// The route of exactly this method and path, `None` when the gateway does not forward it. An
    /// id of the path takes letters, digits, `-`, `_`, `.` and `~` only: nothing that could make
    /// the path mean another route to LoginFlow.
    pub fn find(method: &Method, path: &str) -> Option<&'static GatewayRoute> {
        ROUTES
            .iter()
            .find(|route| route.method == *method && is_path_of(route.path, path))
    }

    /// The route's method.
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// The route's path pattern (`/v1/user/passkeys/{id}`), the same on the product's API and on
    /// LoginFlow.
    pub fn path(&self) -> &'static str {
        self.path
    }
}

fn is_path_of(pattern: &str, path: &str) -> bool {
    let mut segments = path.split('/');
    let matches_pattern = pattern.split('/').all(|expected| {
        segments.next().is_some_and(|segment| {
            if expected.starts_with('{') {
                is_plain_id(segment)
            } else {
                segment == expected
            }
        })
    });
    matches_pattern && segments.next().is_none()
}

/// An id made of unreserved characters (RFC 3986 §2.3), and not a dot segment.
fn is_plain_id(segment: &str) -> bool {
    !matches!(segment, "" | "." | "..")
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte))
}
