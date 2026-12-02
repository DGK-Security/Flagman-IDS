//! `flagmand backup` and `flagmand check-db`: maintenance of the database
//! file. Both open it read-only, so they are safe while the sensor runs.

use crate::cli::DatabaseArgs;
use crate::config::Config;
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

fn database_path(args: &DatabaseArgs) -> Result<PathBuf> {
    if let Some(db) = &args.db {
        return Ok(db.clone());
    }
    let config = Config::load(Config::default_path(args.config.as_deref()).as_deref())?;
    Ok(config.storage.path)
}

/// `flagmand backup --to FILE`
pub fn backup(args: &DatabaseArgs, to: &Path) -> Result<()> {
    let source = database_path(args)?;
    if to.exists() {
        bail!("{} already exists; choose a new file name", to.display());
    }
    flagman_store::backup_to(&source, to).with_context(|| {
        format!(
            "could not copy {} to {} (reading the database may need sudo)",
            source.display(),
            to.display()
        )
    })?;
    let check = flagman_store::check_database(to)
        .with_context(|| format!("the copy {} could not be checked", to.display()))?;
    if !check.is_ok() {
        bail!("the copy {} failed its integrity check", to.display());
    }
    println!(
        "Saved {} to {}: schema version {}, {} incidents, {} alerts, {} connections.",
        source.display(),
        to.display(),
        check.schema_version,
        check.incidents,
        check.alerts,
        check.flows
    );
    Ok(())
}

/// `flagmand check-db`
pub fn check_db(args: &DatabaseArgs) -> Result<()> {
    let path = database_path(args)?;
    let check = flagman_store::check_database(&path).with_context(|| {
        format!(
            "could not read {} (reading the database may need sudo)",
            path.display()
        )
    })?;
    println!("Database: {}", path.display());
    println!(
        "Schema version: {} (this Flagman: {})",
        check.schema_version,
        flagman_store::SCHEMA_VERSION
    );
    println!(
        "Rows: {} incidents, {} alerts, {} connections",
        check.incidents, check.alerts, check.flows
    );
    if check.is_ok() {
        println!("Integrity: ok");
        Ok(())
    } else {
        for problem in check.integrity.iter().take(20) {
            println!("Integrity problem: {problem}");
        }
        bail!(
            "{} is damaged; restore a backup (see docs/linux-pro/backup-and-restore.md)",
            path.display()
        )
    }
}
