/// Normalizes single-dash long CLI options (`-up ws`, `-tls-enable=true`, `-listen 9001`)
/// into clap-compatible double-dash options (`--up ws`, `--tls-enable=true`, `--listen 9001`),
/// leaving single-character short flags (`-l`, `-c`, `-s`) untouched.
pub fn normalize_cli_flags<I, S>(args: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    args.into_iter()
        .enumerate()
        .map(|(idx, raw)| {
            let s = raw.into();
            if idx == 0 || !s.starts_with('-') || s.starts_with("--") {
                return s;
            }
            let rest = &s[1..];
            let name = rest.split('=').next().unwrap_or(rest);
            if name.len() > 1 && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
                format!("-{s}")
            } else {
                s
            }
        })
        .collect()
}

pub fn collect_explicit_flags(normalized_args: &[String]) -> std::collections::BTreeSet<String> {
    let mut set = std::collections::BTreeSet::new();
    for tok in normalized_args.iter().skip(1) {
        if !tok.starts_with('-') {
            continue;
        }
        let name = tok.trim_start_matches('-').split('=').next().unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let canonical = match name {
            "s" => "secret",
            "l" => "listen",
            "c" => "connect",
            "e" => "exec",
            other => other,
        };
        set.insert(canonical.to_string());
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_single_dash_long_flags() {
        let out = normalize_cli_flags([
            "node",
            "-l",
            "9001",
            "-up",
            "ws",
            "-tls-enable=true",
            "--down",
            "raw",
            "-c",
            "127.0.0.1:8080",
            "-s",
            "secret",
            "-listen",
            "127.0.0.1:9000",
        ]);
        assert_eq!(
            out,
            vec![
                "node",
                "-l",
                "9001",
                "--up",
                "ws",
                "--tls-enable=true",
                "--down",
                "raw",
                "-c",
                "127.0.0.1:8080",
                "-s",
                "secret",
                "--listen",
                "127.0.0.1:9000",
            ]
        );
    }
}
