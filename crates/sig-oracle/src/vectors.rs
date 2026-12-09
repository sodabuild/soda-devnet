//! Reading the JSON vector files. Shared by every mode.

use serde_json::Value;
use std::{fs, path::Path};

/// Reads and parses one JSON file.
pub fn read(path: &Path) -> Result<Value, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// The array `name` of a file's top-level object.
pub fn array<'a>(json: &'a Value, file: &str, name: &str) -> Result<&'a [Value], String> {
    json[name]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| format!("{file}: no array `{name}`"))
}

/// The bytes of a field written as "0x" and hex digits.
pub fn hex(case: &Value, field: &str) -> Result<Vec<u8>, String> {
    let text = case[field]
        .as_str()
        .ok_or_else(|| format!("`{field}` is not a string"))?;
    unhex(text).map_err(|e| format!("`{field}`: {e}"))
}

/// A text field.
pub fn string<'a>(case: &'a Value, field: &str) -> Result<&'a str, String> {
    case[field]
        .as_str()
        .ok_or_else(|| format!("`{field}` is not a string"))
}

/// A boolean field.
pub fn boolean(case: &Value, field: &str) -> Result<bool, String> {
    case[field]
        .as_bool()
        .ok_or_else(|| format!("`{field}` is not true or false"))
}

/// Decodes "0x" followed by an even number of hex digits.
pub fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let digits = text
        .strip_prefix("0x")
        .ok_or_else(|| String::from("no 0x prefix"))?;
    if digits.len() % 2 != 0 {
        return Err(String::from("an odd number of hex digits"));
    }
    // `from_str_radix` alone would take a sign, as in "+1".
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(String::from("not hex digits"));
    }
    (0..digits.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&digits[i..i + 2], 16).map_err(|_| String::from("not hex digits"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::unhex;

    #[test]
    fn unhex_reads_bytes() {
        assert_eq!(unhex("0x").unwrap(), Vec::<u8>::new());
        assert_eq!(unhex("0x00ff10Ab").unwrap(), vec![0x00, 0xff, 0x10, 0xab]);
    }

    #[test]
    fn unhex_rejects_bad_input() {
        assert!(unhex("00ff").is_err(), "no prefix");
        assert!(unhex("0x0").is_err(), "odd length");
        assert!(unhex("0xzz").is_err(), "not hex");
        assert!(unhex("0x+1").is_err(), "a sign is not a hex digit");
    }
}
