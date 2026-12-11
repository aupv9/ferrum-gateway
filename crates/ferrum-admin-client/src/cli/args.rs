//! Argument parsing for `ferrum admin`, by hand like the repository's other binaries: long flags (`--flag value` or
//! `--flag=value`), the short aliases `-f`, `-o`, `-y` and `-h`, and positional words for the command.

use std::collections::BTreeMap;
use std::ffi::OsStr;

use crate::error::ClientError;

/// Flags that take a value, with their short alias.
const VALUE_FLAGS: &[(&str, Option<&str>)] = &[
    ("server", None),
    ("token-file", None),
    ("cert", None),
    ("key", None),
    ("cacert", None),
    ("tls-server-name", None),
    ("tenant", None),
    ("timeout", None),
    ("output", Some("o")),
    ("file", Some("f")),
    ("to", None),
    ("limit", None),
];

/// Flags without a value.
const SWITCHES: &[(&str, Option<&str>)] = &[
    ("yes", Some("y")),
    ("dry-run", None),
    ("composed", None),
    ("no-color", None),
    ("help", Some("h")),
];

/// Parsed arguments: positional words in order and the flags by long name.
#[derive(Debug, Default, PartialEq)]
pub struct Args {
    pub words: Vec<String>,
    values: BTreeMap<&'static str, String>,
    switches: Vec<&'static str>,
}

impl Args {
    pub fn parse(raw: &[&OsStr]) -> Result<Args, ClientError> {
        let mut args = Args::default();
        let mut iter = raw.iter();
        let mut only_words = false;
        while let Some(raw) = iter.next() {
            let arg = raw.to_str().ok_or_else(|| {
                ClientError::Usage(format!("argument {raw:?} is not valid UTF-8"))
            })?;
            if only_words || !arg.starts_with('-') || arg == "-" {
                args.words.push(arg.to_owned());
                continue;
            }
            if arg == "--" {
                only_words = true;
                continue;
            }
            let (name, inline) = match arg.strip_prefix("--") {
                Some(long) => match long.split_once('=') {
                    Some((name, value)) => (name, Some(value.to_owned())),
                    None => (long, None),
                },
                None => (&arg[1..], None),
            };
            let long = arg.starts_with("--");
            let find = |table: &'static [(&'static str, Option<&'static str>)]| {
                table
                    .iter()
                    .find(|(full, short)| {
                        if long {
                            *full == name
                        } else {
                            *short == Some(name)
                        }
                    })
                    .map(|(full, _)| *full)
            };
            if let Some(flag) = find(VALUE_FLAGS) {
                let value = match inline {
                    Some(value) => value,
                    None => iter
                        .next()
                        .and_then(|value| value.to_str())
                        .map(str::to_owned)
                        .ok_or_else(|| ClientError::Usage(format!("{arg} needs a value")))?,
                };
                if args.values.insert(flag, value).is_some() {
                    return Err(ClientError::Usage(format!("--{flag} given twice")));
                }
            } else if let Some(flag) = find(SWITCHES) {
                if inline.is_some() {
                    return Err(ClientError::Usage(format!("--{flag} takes no value")));
                }
                args.switches.push(flag);
            } else {
                return Err(ClientError::Usage(format!("unknown option {arg}")));
            }
        }
        Ok(args)
    }

    /// A flag's value.
    pub fn value(&self, flag: &str) -> Option<&str> {
        self.values.get(flag).map(String::as_str)
    }

    /// A flag's value, or the environment variable's.
    pub fn value_or_env(&self, flag: &str, variable: &str) -> Option<String> {
        self.value(flag).map(str::to_owned).or_else(|| {
            std::env::var(variable)
                .ok()
                .filter(|value| !value.is_empty())
        })
    }

    pub fn has(&self, switch: &str) -> bool {
        self.switches.contains(&switch)
    }

    /// Fails when a flag is given that `allowed` does not list (connection flags are always allowed).
    pub fn only(&self, command: &str, allowed: &[&str]) -> Result<(), ClientError> {
        const ALWAYS: &[&str] = &[
            "server",
            "token-file",
            "cert",
            "key",
            "cacert",
            "tls-server-name",
            "timeout",
            "output",
            "no-color",
            "help",
        ];
        let given = self
            .values
            .keys()
            .copied()
            .chain(self.switches.iter().copied());
        for flag in given {
            if !ALWAYS.contains(&flag) && !allowed.contains(&flag) {
                return Err(ClientError::Usage(format!(
                    "`ferrum admin {command}` does not take --{flag}"
                )));
            }
        }
        Ok(())
    }

    /// A flag's value as a number.
    pub fn number(&self, flag: &str) -> Result<Option<u64>, ClientError> {
        self.value(flag)
            .map(|value| {
                value.parse::<u64>().map_err(|_| {
                    ClientError::Usage(format!("--{flag} {value:?}: expected a number"))
                })
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(words: &[&str]) -> Result<Args, ClientError> {
        let raw: Vec<&OsStr> = words.iter().map(OsStr::new).collect();
        Args::parse(&raw)
    }

    #[test]
    fn words_flags_and_aliases() {
        let args = parse(&[
            "tenant",
            "apply",
            "--tenant=acme",
            "-f",
            "slice.yaml",
            "-y",
            "--server",
            "http://x:1",
        ])
        .unwrap();
        assert_eq!(args.words, ["tenant", "apply"]);
        assert_eq!(args.value("tenant"), Some("acme"));
        assert_eq!(args.value("file"), Some("slice.yaml"));
        assert_eq!(args.value("server"), Some("http://x:1"));
        assert!(args.has("yes"));
        assert!(!args.has("dry-run"));
    }

    #[test]
    fn stdin_and_double_dash() {
        let args = parse(&["apply", "-f", "-", "--", "--odd"]).unwrap();
        assert_eq!(args.value("file"), Some("-"));
        assert_eq!(args.words, ["apply", "--odd"]);
    }

    #[test]
    fn usage_errors() {
        for bad in [
            &["--server"][..],
            &["--bogus"],
            &["-x"],
            &["--yes=1"],
            &["--to", "1", "--to", "2"],
        ] {
            assert!(matches!(parse(bad), Err(ClientError::Usage(_))), "{bad:?}");
        }
        let args = parse(&["status", "--to", "3"]).unwrap();
        assert!(args.only("status", &[]).is_err());
        assert!(args.only("rollback", &["to"]).is_ok());
        assert!(parse(&["--limit", "x"]).unwrap().number("limit").is_err());
    }
}
