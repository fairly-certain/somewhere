use serde::Deserialize;

#[derive(Deserialize)]
pub(super) struct OpAccount {
    #[serde(default)]
    url: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    user_uuid: String,
    #[serde(default)]
    account_uuid: String,
    #[serde(default)]
    shorthand: String,
}

impl OpAccount {
    pub(super) fn matches_filter(&self, filter: &str) -> bool {
        let wanted = filter.trim();
        if wanted.is_empty() {
            return true;
        }
        let url_shorthand = self
            .url
            .strip_prefix("https://")
            .unwrap_or(&self.url)
            .split('.')
            .next()
            .unwrap_or("");
        self.url.eq_ignore_ascii_case(wanted)
            || self.account_uuid.eq_ignore_ascii_case(wanted)
            || self.user_uuid.eq_ignore_ascii_case(wanted)
            || (!self.shorthand.is_empty() && self.shorthand.eq_ignore_ascii_case(wanted))
            || (!url_shorthand.is_empty() && url_shorthand.eq_ignore_ascii_case(wanted))
    }

    pub(super) fn display_hint(&self) -> String {
        if !self.shorthand.is_empty() {
            self.shorthand.clone()
        } else if !self.url.is_empty() {
            self.url.clone()
        } else if !self.email.is_empty() {
            self.email.clone()
        } else {
            self.account_uuid.clone()
        }
    }
}
