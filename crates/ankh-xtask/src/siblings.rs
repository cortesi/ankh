//! Sequential consumer checks for local work and release qualification.

use std::{error::Error, fs, path::Path, process::Stdio};

use ankh_xtask::command::run_status;
use serde_json::Value;

use crate::cargo_env;

/// The two website projects and both native Verber projects.
const REQUIRED: [&str; 4] = [
    "restless",
    "verber-mono/site",
    "verber-mono/libs/box",
    "verber-mono/products/privacy/box",
];

/// Run each gate independently so a failed prerequisite cannot hide another
/// failure.
pub fn run(ankh: &Path, strict: bool) -> Result<(), Box<dyn Error>> {
    let parent = ankh.parent().ok_or("Ankh has no parent directory")?;
    let mut failures = Vec::new();
    let projects = if strict {
        &REQUIRED[..]
    } else {
        &REQUIRED[..2]
    };
    for project in projects {
        let dir = parent.join(project);
        if !strict && !dir.is_dir() {
            println!("SKIP {project} (missing directory)");
            continue;
        }
        println!("== checking {}", dir.display());
        match check(ankh, &dir, project, strict) {
            Ok(()) => println!("PASS {project}"),
            Err(error) => {
                eprintln!("FAIL {project} ({error})");
                failures.push(*project);
            }
        }
    }
    if !failures.is_empty() {
        return Err(format!("failed sibling checks: {}", failures.join(", ")).into());
    }
    Ok(())
}

/// Start the site database before either gate. Native tests need the CEF
/// runtime environment.
fn check(ankh: &Path, dir: &Path, project: &str, strict: bool) -> Result<(), Box<dyn Error>> {
    if !dir.is_dir() {
        return Err("missing project directory".into());
    }
    let verber = project.starts_with("verber-mono/");
    let native = verber && project != "verber-mono/site";
    let root = ankh.with_file_name("verber-mono");
    if strict {
        if native {
            if !root.join("web/egui-cef/.env.cef").is_file() {
                return Err("missing CEF environment, run cargo xtask cef setup".into());
            }
            run_status(
                cargo_env::command("cargo")
                    .current_dir(&root)
                    .args(["xtask", "cef", "check"]),
                "cargo xtask cef check",
            )?;
        } else {
            check_frontend(ankh, &dir.join("frontend/packages/web"))?;
        }
        check_cargo(ankh, dir)?;
    }
    if project == "verber-mono/site" {
        run_status(
            cargo_env::command("cargo")
                .current_dir(dir)
                .args(["xtask", "web", "dev", "db"]),
            "cargo xtask web dev db",
        )?;
    }
    for gate in ["tidy", "test"] {
        let mut command = if native {
            let mut shell = cargo_env::command("sh");
            shell
                .args(["-ec", r#". "$1"; shift; exec ncode "$@""#, "check-siblings"])
                .arg(root.join("web/egui-cef/.env.cef"));
            shell
        } else {
            cargo_env::command("ncode")
        };
        command.current_dir(dir).arg(gate);
        if verber && gate == "tidy" {
            command.arg("--check");
        }
        run_status(&mut command, &format!("ncode {gate}"))?;
    }
    Ok(())
}

/// Compare canonical paths to catch another checkout behind a symlink.
fn require_path(actual: &Path, expected: &Path) -> Result<(), Box<dyn Error>> {
    if actual.canonicalize()? != expected.canonicalize()? {
        return Err(format!(
            "{} does not resolve to {}",
            actual.display(),
            expected.display()
        )
        .into());
    }
    Ok(())
}

/// Inspect the full resolved graph. The native consumers can use Ankh
/// transitively.
fn check_cargo(ankh: &Path, dir: &Path) -> Result<(), Box<dyn Error>> {
    let output = cargo_env::command("cargo")
        .current_dir(dir)
        .args(["metadata", "--locked", "--format-version", "1"])
        .stderr(Stdio::inherit())
        .output()?;
    if !output.status.success() {
        return Err("cargo metadata failed".into());
    }
    check_packages(ankh, dir, &serde_json::from_slice(&output.stdout)?)
}

/// Reject workspace fallback when a project has no registered packages.
fn check_packages(ankh: &Path, dir: &Path, metadata: &Value) -> Result<(), Box<dyn Error>> {
    let dir = dir.canonicalize()?;
    let workspace = Path::new(
        metadata["workspace_root"]
            .as_str()
            .ok_or("missing workspace root")?,
    );
    if dir != workspace {
        let projects = metadata["metadata"]["nanocode"]["projects"]
            .as_object()
            .ok_or("missing ncode projects")?;
        if !projects.values().any(|project| {
            project["path"]
                .as_str()
                .is_some_and(|path| workspace.join(path) == dir)
        }) {
            return Err("project missing from ncode settings".into());
        }
    }
    let mut member = false;
    let mut found = false;
    for package in metadata["packages"]
        .as_array()
        .ok_or("missing Cargo packages")?
    {
        let name = package["name"].as_str().ok_or("missing package name")?;
        let manifest = Path::new(
            package["manifest_path"]
                .as_str()
                .ok_or("missing manifest path")?,
        );
        if manifest.starts_with(&dir)
            && metadata["workspace_members"]
                .as_array()
                .is_some_and(|members| members.contains(&package["id"]))
        {
            member = true;
        }
        if name.starts_with("ankh-") || name.starts_with("pinpoint-") {
            require_path(manifest, &ankh.join("crates").join(name).join("Cargo.toml"))?;
            found |= name.starts_with("ankh-");
        }
    }
    if !member || !found {
        return Err("missing Cargo workspace member or Ankh dependency".into());
    }
    Ok(())
}

/// Verify each website's file dependencies before pnpm installs the frontend.
fn check_frontend(ankh: &Path, web: &Path) -> Result<(), Box<dyn Error>> {
    let package: Value = serde_json::from_slice(&fs::read(web.join("package.json"))?)?;
    let dependencies = package["dependencies"]
        .as_object()
        .ok_or("missing web dependencies")?;
    for name in ["auth-react", "types", "ui"] {
        let key = format!("@ankh/{name}");
        let path = dependencies
            .get(&key)
            .and_then(Value::as_str)
            .and_then(|path| path.strip_prefix("file:"))
            .ok_or_else(|| format!("missing file dependency {key}"))?;
        require_path(&web.join(path), &ankh.join("frontend/packages").join(name))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde_json::json;
    use tempfile::tempdir;

    use super::{check, check_frontend, check_packages};

    #[test]
    fn missing_project_cannot_pass_strict_gate() {
        let root = tempdir().unwrap();
        assert!(check(root.path(), &root.path().join("absent"), "restless", true).is_err());
    }

    #[test]
    fn missing_cef_cannot_skip_the_native_checks() {
        let root = tempdir().unwrap();
        let dir = root.path().join("verber-mono/libs/box");
        fs::create_dir_all(&dir).unwrap();
        let error = check(
            &root.path().join("ankh"),
            &dir,
            "verber-mono/libs/box",
            true,
        )
        .unwrap_err();
        assert!(error.to_string().contains("CEF"));
    }

    #[test]
    fn refuse_skipped_project_or_wrong_cargo_dependency() {
        let root = tempdir().unwrap();
        let workspace = root.path().canonicalize().unwrap();
        let project = workspace.join("site");
        fs::create_dir_all(&project).unwrap();
        let package = workspace.join("crates/ankh-db");
        fs::create_dir_all(&package).unwrap();
        fs::write(package.join("Cargo.toml"), "").unwrap();
        let mut metadata = json!({
            "workspace_root": workspace,
            "workspace_members": ["site"],
            "metadata": {"nanocode":{"projects":{"web":{"path":"site"}}}},
            "packages": [
                {"name":"web", "id":"site", "manifest_path":project.join("Cargo.toml")},
                {"name":"ankh-db", "id":"db", "manifest_path":package.join("Cargo.toml")}
            ]
        });
        check_packages(&workspace, &project, &metadata).unwrap();
        metadata["workspace_members"] = json!([]);
        assert!(check_packages(&workspace, &project, &metadata).is_err());
        metadata["workspace_members"] = json!(["site"]);
        let wrong = workspace.join("other.toml");
        fs::write(&wrong, "").unwrap();
        metadata["packages"][1]["manifest_path"] = json!(wrong);
        assert!(check_packages(&workspace, &project, &metadata).is_err());
    }

    #[test]
    fn reject_another_frontend_checkout() {
        let root = tempdir().unwrap();
        let web = root.path();
        for name in ["auth-react", "types", "ui", "other"] {
            fs::create_dir_all(web.join("frontend/packages").join(name)).unwrap();
        }
        let deps = r#"{"dependencies":{"@ankh/auth-react":"file:frontend/packages/auth-react","@ankh/ui":"file:frontend/packages/ui","@ankh/types":"file:frontend/packages/types"}}"#;
        fs::write(web.join("package.json"), deps).unwrap();
        check_frontend(web, web).unwrap();
        fs::write(
            web.join("package.json"),
            deps.replace("packages/ui", "packages/other"),
        )
        .unwrap();
        assert!(check_frontend(web, web).is_err());
    }
}
