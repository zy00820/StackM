//! .rpk（Vela 快应用安装包）解析。
//!
//! .rpk 本质是 zip，根目录包含 `manifest.json`，其中 `package` 是包名，
//! `versionCode` 为数字或数字字符串。

use std::io::{Cursor, Read};
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpkInfo {
    pub package_name: String,
    pub version_code: u32,
    pub version_name: Option<String>,
    pub app_name: Option<String>,
    pub file_size: u32,
}

pub fn parse_rpk_bytes(data: &[u8]) -> Result<RpkInfo> {
    let reader = Cursor::new(data);
    let mut archive = zip::ZipArchive::new(reader).context("不是有效的 .rpk（zip）文件")?;

    let manifest_name = {
        let mut found = None;
        for i in 0..archive.len() {
            let entry = archive
                .by_index(i)
                .with_context(|| format!("读取 zip 条目 #{i} 失败"))?;
            let name = entry.name().to_string();
            if name == "manifest.json" || name == "./manifest.json" {
                found = Some(name);
                break;
            }
        }
        found.ok_or_else(|| anyhow!("rpk 中找不到 manifest.json"))?
    };

    let mut manifest_bytes = Vec::new();
    {
        let mut entry = archive
            .by_name(&manifest_name)
            .context("打开 manifest.json 失败")?;
        entry
            .read_to_end(&mut manifest_bytes)
            .context("读取 manifest.json 失败")?;
    }

    let manifest: Value =
        serde_json::from_slice(&manifest_bytes).context("manifest.json 不是合法 JSON")?;
    let package_name = manifest
        .get("package")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow!("manifest.json 缺少 package 字段"))?
        .to_string();

    let version_code = parse_version_code(manifest.get("versionCode"))
        .or_else(|| parse_version_code(manifest.get("version_code")))
        .unwrap_or(1);
    let version_name = manifest
        .get("versionName")
        .or_else(|| manifest.get("version_name"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let app_name = manifest
        .get("name")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    if data.len() > u32::MAX as usize {
        bail!("安装包超过 4GB，协议不支持");
    }

    Ok(RpkInfo {
        package_name,
        version_code,
        version_name,
        app_name,
        file_size: data.len() as u32,
    })
}

fn parse_version_code(value: Option<&Value>) -> Option<u32> {
    match value? {
        Value::Number(n) => n
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .or_else(|| n.as_f64().map(|v| v as u32)),
        Value::String(s) => s.trim().parse::<u32>().ok(),
        _ => None,
    }
}

pub fn load_rpk(path: &Path) -> Result<(RpkInfo, Vec<u8>)> {
    let data = std::fs::read(path)
        .with_context(|| format!("读取安装包失败: {}", path.display()))?;
    let info = parse_rpk_bytes(&data)?;
    Ok((info, data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn build_rpk(manifest: &str) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let options: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default();
            writer.start_file("manifest.json", options).unwrap();
            writer.write_all(manifest.as_bytes()).unwrap();
            writer.start_file("app.js", options).unwrap();
            writer.write_all(b"console.log('hi')").unwrap();
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn parses_manifest_numbers_and_strings() {
        let data = build_rpk(
            r#"{"package":"com.example.stackm","name":"StackM Demo","versionName":"1.2.3","versionCode":42}"#,
        );
        let info = parse_rpk_bytes(&data).unwrap();
        assert_eq!(info.package_name, "com.example.stackm");
        assert_eq!(info.version_code, 42);
        assert_eq!(info.version_name.as_deref(), Some("1.2.3"));
        assert_eq!(info.app_name.as_deref(), Some("StackM Demo"));

        let data = build_rpk(r#"{"package":"com.example.str","versionCode":"7"}"#);
        let info = parse_rpk_bytes(&data).unwrap();
        assert_eq!(info.version_code, 7);
        assert_eq!(info.file_size as usize, data.len());
    }

    #[test]
    fn rejects_missing_manifest_or_package() {
        let bad = build_rpk(r#"{"name":"no package"}"#);
        assert!(parse_rpk_bytes(&bad).is_err());
        assert!(parse_rpk_bytes(b"not a zip").is_err());
    }
}
