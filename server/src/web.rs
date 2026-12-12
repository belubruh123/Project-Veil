//! Embedded single-file pages + a strict Content-Security-Policy built from the
//! SHA-256 hashes of their inline <script>/<style> blocks (no 'unsafe-inline').

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

pub struct Page { pub html: String, pub csp: String }
pub struct Pages { pub app: Page, pub admin: Page }

fn inline_hashes(html: &str, tag: &str) -> Vec<String> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut out = vec![];
    let mut rest = html;
    while let Some(i) = rest.find(&open) {
        let body_start = i + open.len();
        let Some(j) = rest[body_start..].find(&close) else { break };
        let body = &rest[body_start..body_start + j];
        out.push(format!("'sha256-{}'", B64.encode(Sha256::digest(body.as_bytes()))));
        rest = &rest[body_start + j + close.len()..];
    }
    out
}

fn page(html: String) -> Page {
    let scripts = inline_hashes(&html, "script").join(" ");
    let styles = inline_hashes(&html, "style").join(" ");
    let csp = format!(
        "default-src 'none'; script-src {scripts}; style-src {styles}; worker-src blob:; connect-src 'self'; \
         img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
    Page { html, csp }
}

impl Pages {
    pub fn load(dir: Option<PathBuf>) -> Self {
        let read = |name: &str, embedded: &str| match &dir {
            Some(d) => std::fs::read_to_string(d.join(name)).unwrap_or_else(|e| panic!("{name}: {e}")),
            None => embedded.to_string(),
        };
        Pages {
            app: page(read("app.html", include_str!("../../web/app.html"))),
            admin: page(read("admin.html", include_str!("../../web/admin.html"))),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn hashes_inline_blocks() {
        let p = super::page("<style>a{}</style><script>1</script>".into());
        assert!(p.csp.contains("script-src 'sha256-"));
        assert!(p.csp.contains("style-src 'sha256-"));
    }
}
