//! External-URL and token-audience policy.
//!
//! * `open_external`: the GUI may ask the agent to open a URL in the system browser only if it is https and belongs to one of the
//!   account's deployment origins (or the IdP authorization endpoint during sign-in). No file://, no custom schemes, no
//!   arbitrary sites from chat messages without the user's click being routed through this check.
//! * `may_send_token`: a bearer token is attached only to requests for the origins discovered for that account, so a token of
//!   tenant A is never sent to tenant B or to a third party (tenant isolation, brief section 12).
//! * `navigation`: what an in-app service or sign-in window does with a navigation: stay inside the window only for the
//!   account's own origins (plus, for a sign-in window, that sign-in's exact loopback redirect origin); hand other https links
//!   to the system browser; block everything else (file:, custom schemes, javascript:, links with credentials).

use url::Url;

/// Exact scheme+host+port origins (no wildcard subdomains).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OriginSet(Vec<String>);

pub fn origin_of(u: &Url) -> Option<String> {
    match u.origin() {
        url::Origin::Tuple(s, h, p) => Some(format!("{s}://{h}:{p}")),
        url::Origin::Opaque(_) => None,
    }
}

impl OriginSet {
    pub fn new() -> Self {
        Self(Vec::new())
    }

    pub fn add(&mut self, u: &Url) {
        if let Some(o) = origin_of(u) {
            if !self.0.contains(&o) {
                self.0.push(o);
            }
        }
    }

    pub fn contains(&self, u: &Url) -> bool {
        origin_of(u).map(|o| self.0.contains(&o)).unwrap_or(false)
    }

    pub fn iter(&self) -> impl Iterator<Item = &String> {
        self.0.iter()
    }

    /// Rebuilds a set from origin strings received from the agent (each re-parsed; anything that is not an origin is dropped).
    pub fn from_origins<I: IntoIterator<Item = S>, S: AsRef<str>>(v: I) -> Self {
        let mut s = Self::new();
        for o in v {
            if let Ok(u) = Url::parse(o.as_ref()) {
                if u.path() == "/" && u.query().is_none() && u.username().is_empty() {
                    s.add(&u);
                }
            }
        }
        s
    }

    pub fn to_vec(&self) -> Vec<String> {
        self.0.clone()
    }
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum UrlPolicyError {
    #[error("not a valid URL")]
    Invalid,
    #[error("only https links can be opened")]
    Scheme,
    #[error("link is not part of this Office Unbound deployment")]
    Foreign,
    #[error("link contains credentials")]
    Userinfo,
}

/// Validates a URL the user wants to open in the system browser.
pub fn open_external(raw: &str, allowed: &OriginSet) -> Result<Url, UrlPolicyError> {
    if raw.len() > 4096 || raw.chars().any(|c| c.is_control()) {
        return Err(UrlPolicyError::Invalid);
    }
    let u = Url::parse(raw).map_err(|_| UrlPolicyError::Invalid)?;
    // https only (plus loopback http in test builds, for mock servers).
    if !crate::http::allowed_scheme(&u) {
        return Err(UrlPolicyError::Scheme);
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(UrlPolicyError::Userinfo);
    }
    if !allowed.contains(&u) {
        return Err(UrlPolicyError::Foreign);
    }
    Ok(u)
}

/// What an in-app window does with a top-level navigation (or a new-window request).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Navigation {
    /// Load it in the window (the account's own origins).
    Allow,
    /// Not part of the deployment: open it in the system browser instead.
    Browser(Url),
    /// Never loaded anywhere.
    Block,
}

fn loopback_http(u: &Url) -> bool {
    u.scheme() == "http" && matches!(u.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
}

/// The navigation decision for an in-app window whose allowed origins are `allowed` (pure; the GUI shell applies it).
pub fn navigation(u: &Url, allowed: &OriginSet) -> Navigation {
    if !u.username().is_empty() || u.password().is_some() {
        return Navigation::Block;
    }
    match u.scheme() {
        "about" if matches!(u.path(), "blank" | "srcdoc") => Navigation::Allow,
        // blob: URLs carry their creator's origin (downloads and previews built by the page itself).
        "https" | "blob" if allowed.contains(u) && origin_of(u).is_some_and(|o| o.starts_with("https://") || o.starts_with("http://127.")) => {
            Navigation::Allow
        }
        "http" if loopback_http(u) && allowed.contains(u) => Navigation::Allow,
        "https" if u.as_str().len() <= 4096 => Navigation::Browser(u.clone()),
        _ => Navigation::Block,
    }
}

/// The origin of the loopback `redirect_uri` in an authorization URL (`http://127.0.0.1:<port>`), if it has one.
pub fn loopback_redirect_origin(authorize: &Url) -> Option<String> {
    let (_, r) = authorize.query_pairs().find(|(k, _)| k == "redirect_uri")?;
    let r = Url::parse(&r).ok()?;
    if !loopback_http(&r) || r.port().is_none() || !r.username().is_empty() {
        return None;
    }
    origin_of(&r)
}

/// The origins a sign-in window may navigate to: the deployment's, the authorization page's own (Keycloak, or MAS for chat) and
/// this sign-in's loopback redirect. Refuses an authorization URL that is not https or has no loopback redirect.
pub fn sign_in_window_origins(authorize: &Url, deployment: &OriginSet) -> Result<OriginSet, UrlPolicyError> {
    if !crate::http::allowed_scheme(authorize) {
        return Err(UrlPolicyError::Scheme);
    }
    if !authorize.username().is_empty() || authorize.password().is_some() {
        return Err(UrlPolicyError::Userinfo);
    }
    let lb = loopback_redirect_origin(authorize).ok_or(UrlPolicyError::Invalid)?;
    let mut s = deployment.clone();
    s.add(authorize);
    s.add(&Url::parse(&lb).map_err(|_| UrlPolicyError::Invalid)?);
    Ok(s)
}

pub fn may_send_token(target: &Url, allowed: &OriginSet) -> bool {
    crate::http::allowed_scheme(target) && allowed.contains(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set() -> OriginSet {
        let mut s = OriginSet::new();
        s.add(&Url::parse("https://cloud.a.example/").unwrap());
        s.add(&Url::parse("https://auth.a.example/realms/ou").unwrap());
        s
    }

    #[test]
    fn opens_only_deployment_https() {
        assert!(open_external("https://cloud.a.example/f/123", &set()).is_ok());
        assert_eq!(open_external("http://cloud.a.example/", &set()), Err(UrlPolicyError::Scheme));
        assert_eq!(open_external("file:///C:/Windows/System32/cmd.exe", &set()), Err(UrlPolicyError::Scheme));
        assert_eq!(open_external("ms-settings:", &set()), Err(UrlPolicyError::Scheme));
        assert_eq!(open_external("https://cloud.a.example.evil.test/", &set()), Err(UrlPolicyError::Foreign));
        assert_eq!(open_external("https://cloud.b.example/", &set()), Err(UrlPolicyError::Foreign));
        assert_eq!(open_external("https://x@cloud.a.example/", &set()), Err(UrlPolicyError::Userinfo));
        assert_eq!(open_external("https://cloud.a.example:8443/", &set()), Err(UrlPolicyError::Foreign), "port is part of the origin");
        assert_eq!(open_external("https://cloud.a.example/\n", &set()), Err(UrlPolicyError::Invalid));
    }

    fn nav(u: &str, s: &OriginSet) -> Navigation {
        navigation(&Url::parse(u).unwrap(), s)
    }

    #[test]
    fn navigation_stays_on_deployment_origins_only() {
        let s = set();
        assert_eq!(nav("https://cloud.a.example/files/", &s), Navigation::Allow);
        assert_eq!(nav("https://auth.a.example/realms/ou/protocol/openid-connect/auth?x=1", &s), Navigation::Allow);
        assert_eq!(nav("about:blank", &s), Navigation::Allow);
        assert_eq!(nav("blob:https://cloud.a.example/1b2c", &s), Navigation::Allow);
        assert_eq!(nav("blob:https://evil.example/1b2c", &s), Navigation::Block);
        assert!(matches!(nav("https://www.wikipedia.org/wiki/X", &s), Navigation::Browser(_)), "foreign https: system browser");
        assert!(matches!(nav("https://cloud.a.example.evil.test/", &s), Navigation::Browser(_)), "look-alike host is foreign");
        assert!(matches!(nav("https://cloud.a.example:8443/", &s), Navigation::Browser(_)), "port is part of the origin");
        assert_eq!(nav("http://cloud.a.example/", &s), Navigation::Block, "plain http is never loaded or handed on");
        assert_eq!(nav("https://x:y@cloud.a.example/", &s), Navigation::Block);
        assert_eq!(nav("https://x@www.example.org/", &s), Navigation::Block);
        assert_eq!(nav("file:///C:/Windows/System32/cmd.exe", &s), Navigation::Block);
        assert_eq!(nav("javascript:alert(1)", &s), Navigation::Block);
        assert_eq!(nav("ms-settings:", &s), Navigation::Block);
        assert_eq!(nav("mailto:a@b.example", &s), Navigation::Block);
        assert_eq!(nav("data:text/html,<b>x</b>", &s), Navigation::Block);
        assert_eq!(nav("http://127.0.0.1:5555/?code=x", &s), Navigation::Block, "loopback only when it is this sign-in's");
    }

    #[test]
    fn sign_in_window_allows_its_own_loopback_only() {
        let a = Url::parse(
            "https://auth.a.example/realms/ou/protocol/openid-connect/auth?client_id=c&redirect_uri=http%3A%2F%2F127.0.0.1%3A49152&state=s",
        )
        .unwrap();
        assert_eq!(loopback_redirect_origin(&a).as_deref(), Some("http://127.0.0.1:49152"));
        let w = sign_in_window_origins(&a, &set()).unwrap();
        assert_eq!(nav("http://127.0.0.1:49152/?code=c&state=s", &w), Navigation::Allow);
        assert_eq!(nav("http://127.0.0.1:49153/?code=c&state=s", &w), Navigation::Block, "another port");
        assert_eq!(nav("http://localhost:49152/", &w), Navigation::Block);
        assert_eq!(nav("https://cloud.a.example/", &w), Navigation::Allow);
        // MAS (chat) authorize page: its own origin joins the window's set.
        let m = Url::parse("https://mas.a.example/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A50000%2Fcallback").unwrap();
        let w = sign_in_window_origins(&m, &set()).unwrap();
        assert_eq!(nav("https://mas.a.example/login", &w), Navigation::Allow);
        assert_eq!(nav("http://127.0.0.1:50000/callback?code=1", &w), Navigation::Allow);
        // Refused: no loopback redirect, a non-loopback redirect, plain http.
        let bad = Url::parse("https://auth.a.example/auth?redirect_uri=https%3A%2F%2Fevil.example%2F").unwrap();
        assert_eq!(sign_in_window_origins(&bad, &set()), Err(UrlPolicyError::Invalid));
        let bad = Url::parse("https://auth.a.example/auth").unwrap();
        assert_eq!(sign_in_window_origins(&bad, &set()), Err(UrlPolicyError::Invalid));
        let bad = Url::parse("http://auth.a.example/auth?redirect_uri=http%3A%2F%2F127.0.0.1%3A1").unwrap();
        assert_eq!(sign_in_window_origins(&bad, &set()), Err(UrlPolicyError::Scheme));
    }

    #[test]
    fn origin_strings_round_trip() {
        let s = set();
        let back = OriginSet::from_origins(s.to_vec());
        assert_eq!(back, s);
        assert_eq!(OriginSet::from_origins(["https://x.example/path", "not a url", "file:///c:/"]), OriginSet::new());
    }

    #[test]
    fn token_audience() {
        assert!(may_send_token(&Url::parse("https://cloud.a.example/remote.php/dav/").unwrap(), &set()));
        assert!(!may_send_token(&Url::parse("https://cloud.b.example/remote.php/dav/").unwrap(), &set()));
        assert!(!may_send_token(&Url::parse("http://cloud.a.example/").unwrap(), &set()));
    }
}
