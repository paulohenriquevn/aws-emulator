// SPDX-License-Identifier: CC0-1.0

//! fork: a DB instance whose engine is PostgreSQL, served by a real PostgreSQL server.
//!
//! With [`BACKEND_ENV`] set to `docker`, `CreateDBInstance` for engine `postgres` starts a
//! `postgres:<major version>` container instead of the in-process SQLite engine. The master
//! user, its password and `DBName` are the ones the request gave (or the password RDS
//! generated for a managed secret).
//!
//! The master user holds the roles it holds on RDS ("Understanding the rds_superuser role",
//! Amazon RDS User Guide): `LOGIN NOSUPERUSER INHERIT CREATEDB CREATEROLE NOREPLICATION`,
//! a member of `rds_superuser`, which holds `rds_password` and `rds_replication` with their
//! admin option and the predefined `pg_monitor` and `pg_signal_backend`. It owns the
//! database it connects to first (`DBName`, else `postgres`). The cluster's superuser is
//! [`ADMIN_USER`], whose password is removed once the roles exist, so no client logs in as
//! it: the emulator reaches it through the container's local socket alone. So a statement
//! only a superuser may run fails as it does on RDS.
//!
//! Extensions follow RDS too ("Using PostgreSQL extensions with Amazon RDS for PostgreSQL",
//! Amazon RDS User Guide). Only the extensions RDS supports for the instance's major version
//! are available ([`supported_extensions`], pinned in `postgres_extensions/supported.txt`
//! from the Amazon RDS for PostgreSQL Release Notes): the control files of every other
//! extension the image ships are removed. A supported extension PostgreSQL leaves to a
//! superuser is marked trusted, so a non-superuser can run its `CREATE EXTENSION`, and an
//! event trigger in every database (templates included, so a new database carries it)
//! refuses it unless its creator is a member of `rds_superuser`. The same trigger refuses an
//! extension `rds.allowed_extensions` does not list, for every role; the parameter's value
//! comes from the instance's DB parameter group and is written to the server's
//! configuration, at start and on every change applied immediately
//! ([`PostgresContainer::set_allowed_extensions`]). Two traces of this stay visible where
//! RDS shows none: the `trusted` column of `pg_available_extension_versions` reads true for
//! those extensions, and each database holds a schema `rdsadmin` with the trigger's
//! functions.
//!
//! The container listens on a loopback port only; what the
//! instance publishes as its `Endpoint` is still a listener of this emulator, and every
//! connection it accepts is passed on byte for byte to the container
//! ([`PostgresContainerProxy`]). So a client speaks to PostgreSQL itself (its SQL, its
//! extensions, SCRAM authentication and TLS), while the published port, the instance status
//! and the security groups stay decisions of this emulator.
//!
//! What the proxy does before passing a connection on, with the rules the in-process engine
//! applies ([`super::wire_session::precheck`]): it answers `SSLRequest` and runs TLS itself
//! with the emulator's certificate (so `sslmode=verify-full` works against the emulator's CA
//! bundle), refuses a session the instance is not `available` for, and refuses a plaintext
//! session when `rds.force_ssl` is on, with PostgreSQL's own error for each. The startup
//! message then goes to the container, and from there on the bytes flow unchanged. A reboot
//! or a stop severs the connections already open. The container itself runs without TLS: it
//! is reached on loopback only.
//!
//! The container is removed when the instance's endpoint is dropped, which is what
//! `DeleteDBInstance` does. Containers carry the label [`CONTAINER_LABEL`], so ones left
//! behind by an emulator that was killed can be found and removed.

use std::net::SocketAddr;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::watch;


/// The environment variable that chooses the backend of PostgreSQL DB instances.
pub const BACKEND_ENV: &str = "EMULATOR_RDS_BACKEND";

/// The environment variable that names the image repository the containers run, for a
/// mirror or a private registry. The tag is always the instance's major version.
pub const IMAGE_ENV: &str = "EMULATOR_RDS_POSTGRES_IMAGE";

/// The image repository when [`IMAGE_ENV`] is unset.
pub const DEFAULT_IMAGE_REPOSITORY: &str = "postgres";

/// The major version a container runs when the request names none: the RDS default for
/// PostgreSQL.
pub const DEFAULT_MAJOR_VERSION: &str = "17";

/// The label every container this module starts carries.
pub const CONTAINER_LABEL: &str = "aws-emulator.service=rds";

/// How long a container may take to accept connections, image pull included.
const READY_TIMEOUT: Duration = Duration::from_secs(300);

/// How often readiness is probed while the container starts.
const READY_POLL: Duration = Duration::from_millis(500);

/// The cluster's superuser, which RDS also names `rdsadmin` and reserves for itself.
pub const ADMIN_USER: &str = "rdsadmin";

/// The DB parameter that lists the extensions an instance may install: `*`, the default, for
/// every supported one ("Restricting installation of PostgreSQL extensions", Amazon RDS User
/// Guide).
pub const ALLOWED_EXTENSIONS_PARAMETER: &str = "rds.allowed_extensions";

/// [`ALLOWED_EXTENSIONS_PARAMETER`]'s default: every extension the version supports.
pub const EVERY_EXTENSION: &str = "*";

/// The extensions RDS for PostgreSQL supports per major version, with the source and the
/// date they were read (`postgres_extensions/update.py` rebuilds it).
const SUPPORTED_EXTENSIONS: &str = include_str!("postgres_extensions/supported.txt");

/// The extensions RDS for PostgreSQL supports for `major` (`16`), as `CREATE EXTENSION`
/// names them, or `None` for a major version the pinned list does not cover.
#[must_use]
pub fn supported_extensions(major: &str) -> Option<Vec<&'static str>> {
    SUPPORTED_EXTENSIONS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| {
            let (version, names) = line.split_once(':')?;
            (version.trim() == major).then(|| names.split_whitespace().collect())
        })
}

/// The port PostgreSQL listens on inside the container.
const CONTAINER_PORT: &str = "5432/tcp";

/// Whether `value` of [`BACKEND_ENV`] turns the container backend on: `docker`, in any
/// case, surrounding whitespace ignored. Anything else keeps the in-process engine.
#[must_use]
pub fn docker_backend_enabled(value: Option<&str>) -> bool {
    value.is_some_and(|value| value.trim().eq_ignore_ascii_case("docker"))
}

/// Whether the process is configured for the container backend.
#[must_use]
pub fn docker_backend_configured() -> bool {
    docker_backend_enabled(std::env::var(BACKEND_ENV).ok().as_deref())
}

/// The major version of `engine_version`: the part before the first dot (`16.4` is `16`),
/// and [`DEFAULT_MAJOR_VERSION`] when the request names none.
#[must_use]
pub fn major_version(engine_version: Option<&str>) -> &str {
    engine_version
        .map(str::trim)
        .and_then(|version| version.split('.').next())
        .filter(|major| !major.is_empty())
        .unwrap_or(DEFAULT_MAJOR_VERSION)
}

/// The image a DB instance of `engine_version` runs: `<repository>:<major version>`
/// ([`major_version`]: `16.4` runs `16`).
#[must_use]
pub fn image_for(repository: &str, engine_version: Option<&str>) -> String {
    format!("{repository}:{}", major_version(engine_version))
}

/// The container name for the DB instance with `resource_id` (`db-...`): Docker names allow
/// `[a-zA-Z0-9_.-]`, which a resource id already is.
#[must_use]
pub fn container_name(resource_id: &str) -> String {
    let safe: String = resource_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c.to_ascii_lowercase() } else { '-' })
        .collect();
    format!("aws-emulator-rds-{safe}")
}

/// What the container is started with.
#[derive(Clone)]
pub struct ContainerSpec {
    pub name: String,
    pub image: String,
    pub master_username: String,
    pub master_password: String,
    /// `DBName`, or `None` for an instance created without one, which has only the
    /// `postgres` database.
    pub database: Option<String>,
    /// The major version the image runs ([`major_version`]), which decides the extensions
    /// the instance supports.
    pub major_version: String,
    /// The value of [`ALLOWED_EXTENSIONS_PARAMETER`] in the instance's DB parameter group,
    /// [`EVERY_EXTENSION`] where the group sets none.
    pub allowed_extensions: String,
}

impl std::fmt::Debug for ContainerSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContainerSpec")
            .field("name", &self.name)
            .field("image", &self.image)
            .field("master_username", &self.master_username)
            .field("master_password", &"<redacted>")
            .field("database", &self.database)
            .field("major_version", &self.major_version)
            .field("allowed_extensions", &self.allowed_extensions)
            .finish()
    }
}

/// Where a container has got to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerState {
    Starting,
    Ready(SocketAddr),
    Failed(String),
}

/// A PostgreSQL container started for one DB instance. Dropping it removes the container.
pub struct PostgresContainer {
    name: String,
    state: watch::Receiver<ContainerState>,
    /// The id `docker run` answered, once it has. The container is removed by this id and
    /// never by its name: a newer container of the same name (a resource deleted and one of
    /// the same id created) belongs to someone else.
    container_id: Arc<std::sync::OnceLock<String>>,
}

impl std::fmt::Debug for PostgresContainer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresContainer")
            .field("name", &self.name)
            .field("state", &*self.state.borrow())
            .finish()
    }
}

impl PostgresContainer {
    /// Start the container `spec` describes, in the background: the call returns at once,
    /// and [`Self::ready`] answers when the server accepts connections.
    #[must_use]
    pub fn start(spec: ContainerSpec) -> Arc<Self> {
        let (sender, receiver) = watch::channel(ContainerState::Starting);
        let name = spec.name.clone();
        let container_id = Arc::new(std::sync::OnceLock::new());
        let started = Arc::clone(&container_id);
        tokio::spawn(async move {
            let outcome = run_container(&spec, &started, || sender.is_closed()).await;
            // A container dropped while it started is not a failure anybody waits on.
            if let (Err(reason), false) = (&outcome, sender.is_closed()) {
                tracing::error!(container = %spec.name, image = %spec.image, %reason, "the PostgreSQL container did not start");
            }
            let delivered = sender.send(match outcome {
                Ok(address) => ContainerState::Ready(address),
                Err(reason) => ContainerState::Failed(reason),
            });
            // Dropped while it started, before its id was known to the drop: nobody else
            // removes it.
            if delivered.is_err() {
                if let Some(id) = started.get() {
                    remove_container(id.clone());
                }
            }
        });
        Arc::new(Self { name, state: receiver, container_id })
    }

    /// The container's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The loopback address the server accepts connections on, once it does.
    pub async fn ready(&self) -> Result<SocketAddr, String> {
        let mut state = self.state.clone();
        let waited = tokio::time::timeout(READY_TIMEOUT, async {
            loop {
                match &*state.borrow_and_update() {
                    ContainerState::Ready(address) => return Ok(*address),
                    ContainerState::Failed(reason) => return Err(reason.clone()),
                    ContainerState::Starting => {}
                }
                if state.changed().await.is_err() {
                    return Err("the container's start task ended without an outcome".to_string());
                }
            }
        })
        .await;
        waited.unwrap_or_else(|_| Err(format!("container {} was not ready within {READY_TIMEOUT:?}", self.name)))
    }

    /// Change the master user's password in the server, as `ModifyDBInstance` with
    /// `MasterUserPassword` does, without awaiting anything (the caller holds the store's
    /// guard in scope). A server that already runs is changed before this returns, so the
    /// next session logs in with the new password; one still starting is changed by a task
    /// once it is ready. A failure is logged as an error naming the container.
    pub fn change_master_password(self: &Arc<Self>, username: String, password: String) {
        let ready = matches!(&*self.state.borrow(), ContainerState::Ready(_));
        if ready {
            log_password_outcome(&self.name, run_password_change(&self.name, &username, &password));
            return;
        }
        let container = Arc::clone(self);
        tokio::spawn(async move {
            let outcome = match container.ready().await {
                Ok(_) => {
                    let name = container.name.clone();
                    tokio::task::spawn_blocking(move || run_password_change(&name, &username, &password))
                        .await
                        .unwrap_or_else(|error| Err(format!("the password change task failed: {error}")))
                }
                Err(reason) => Err(reason),
            };
            log_password_outcome(&container.name, outcome);
        });
    }
}

impl PostgresContainer {
    /// Write `value` as the server's [`ALLOWED_EXTENSIONS_PARAMETER`], as RDS applies a
    /// change to that dynamic parameter immediately, without awaiting anything (the caller
    /// may hold the store's guard). A server that already runs is changed before this
    /// returns; one still starting reads the value its spec carried and is changed by a
    /// task once it is ready. A failure is logged as an error naming the container.
    pub fn set_allowed_extensions(self: &Arc<Self>, value: String) {
        let ready = matches!(&*self.state.borrow(), ContainerState::Ready(_));
        if ready {
            log_allowed_extensions_outcome(&self.name, write_allowed_extensions(&self.name, &value));
            return;
        }
        let container = Arc::clone(self);
        tokio::spawn(async move {
            let outcome = match container.ready().await {
                Ok(_) => {
                    let name = container.name.clone();
                    tokio::task::spawn_blocking(move || write_allowed_extensions(&name, &value))
                        .await
                        .unwrap_or_else(|error| Err(format!("the parameter change task failed: {error}")))
                }
                Err(reason) => Err(reason),
            };
            log_allowed_extensions_outcome(&container.name, outcome);
        });
    }
}

fn log_allowed_extensions_outcome(name: &str, outcome: Result<(), String>) {
    if let Err(reason) = outcome {
        tracing::error!(
            container = %name,
            %reason,
            "rds.allowed_extensions was not written to the PostgreSQL container, so it still \
             installs the extensions its previous value allowed"
        );
    }
}

/// The configuration line that sets [`ALLOWED_EXTENSIONS_PARAMETER`] to `value`, quoted as
/// PostgreSQL's configuration files quote a string.
fn allowed_extensions_setting(value: &str) -> String {
    format!(
        "{ALLOWED_EXTENSIONS_PARAMETER} = '{}'\n",
        value.replace('\\', "\\\\").replace('\'', "''")
    )
}

/// Write [`ALLOWED_EXTENSIONS_PARAMETER`] into the file `rds.conf` the server's
/// `postgresql.conf` includes, then reload the configuration. The event trigger reads the
/// file itself (`pg_file_settings`), so a value a session sets for itself decides nothing.
fn write_allowed_extensions(name: &str, value: &str) -> Result<(), String> {
    use std::io::Write as _;
    let mut child = std::process::Command::new("docker")
        .args(["exec", "-i", "-u", "postgres", name, "sh", "-c", WRITE_RDS_CONF])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("docker exec could not be started: {error}"))?;
    let mut stdin = child.stdin.take().ok_or("docker exec has no standard input")?;
    stdin
        .write_all(allowed_extensions_setting(value).as_bytes())
        .map_err(|error| format!("writing rds.conf: {error}"))?;
    drop(stdin);
    let output = child
        .wait_with_output()
        .map_err(|error| format!("waiting for docker exec: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "writing rds.conf in {name} exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let reload = std::process::Command::new("docker")
        .args(["exec", name, "psql", "-X", "-q", "-U", ADMIN_USER, "-d", "postgres", "-c", "SELECT pg_reload_conf()"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|error| format!("docker exec could not be started: {error}"))?;
    if reload.status.success() {
        Ok(())
    } else {
        Err(format!(
            "reloading the configuration of {name} exited with {}: {}",
            reload.status,
            String::from_utf8_lossy(&reload.stderr).trim()
        ))
    }
}

/// Run as the `postgres` user in the container: `rds.conf` takes the standard input, and
/// `postgresql.conf` includes it once.
const WRITE_RDS_CONF: &str = r#"set -eu
cat > "$PGDATA/rds.conf"
grep -qx "include_if_exists = 'rds.conf'" "$PGDATA/postgresql.conf" || printf "\ninclude_if_exists = 'rds.conf'\n" >> "$PGDATA/postgresql.conf"
"#;

/// Run as root in the container with the supported extensions as its arguments: removes the
/// control file of every extension the image ships that is not one of them, marks trusted
/// each supported one that is not, and prints the names it marked, one per line.
const RESTRICT_EXTENSIONS: &str = r#"set -eu
if command -v pg_config >/dev/null 2>&1; then share="$(pg_config --sharedir)"; else share="/usr/share/postgresql/$PG_MAJOR"; fi
dir="$share/extension"
[ -d "$dir" ] || { echo "no extension directory at $dir" >&2; exit 1; }
for control in "$dir"/*.control; do
  extension="$(basename "$control" .control)"
  case " $* " in
    *" $extension "*) ;;
    *) rm -f "$control"; continue ;;
  esac
  if ! grep -Eq "^[[:space:]]*trusted[[:space:]]*=[[:space:]]*'?(true|on|yes|1)'?[[:space:]]*$" "$control"; then
    printf '\ntrusted = true\n' >> "$control"
    echo "$extension"
  fi
done
"#;

/// The objects every database holds so `CREATE EXTENSION` follows RDS (see the module
/// docs), created by [`ADMIN_USER`] with the extensions only `rds_superuser` may create set
/// as the psql variable `superuser_extensions`, separated by spaces.
const EXTENSION_TRIGGERS_SQL: &str = r#"\set ON_ERROR_STOP 1
BEGIN;
CREATE SCHEMA rdsadmin AUTHORIZATION rdsadmin;
REVOKE ALL ON SCHEMA rdsadmin FROM PUBLIC;
CREATE TABLE rdsadmin.superuser_extensions (extname name PRIMARY KEY);
INSERT INTO rdsadmin.superuser_extensions
  SELECT DISTINCT listed FROM unnest(pg_catalog.string_to_array(:'superuser_extensions', ' ')) AS listed
  WHERE listed <> '';
CREATE FUNCTION rdsadmin.note_extensions_before_create() RETURNS event_trigger
LANGUAGE plpgsql AS $fn$
BEGIN
  PERFORM pg_catalog.set_config(
    'rdsadmin.extensions_before_create',
    coalesce((SELECT pg_catalog.string_agg(e.oid::text, ',') FROM pg_catalog.pg_extension e), ''),
    true);
END
$fn$;
CREATE FUNCTION rdsadmin.check_created_extensions() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
DECLARE
  noted text := pg_catalog.current_setting('rdsadmin.extensions_before_create', true);
  existing oid[];
  allowed text;
  created record;
BEGIN
  IF noted IS NULL THEN
    RETURN;
  END IF;
  existing := pg_catalog.string_to_array(noted, ',')::oid[];
  SELECT f.setting INTO allowed FROM pg_catalog.pg_file_settings f
    WHERE f.name = 'rds.allowed_extensions' AND f.error IS NULL
    ORDER BY f.seqno DESC LIMIT 1;
  allowed := pg_catalog.replace(coalesce(allowed, '*'), ' ', '');
  FOR created IN
    SELECT e.extname, e.extowner FROM pg_catalog.pg_extension e
    WHERE NOT e.oid = ANY (existing) ORDER BY e.oid
  LOOP
    IF allowed <> '*' AND NOT created.extname::text = ANY (pg_catalog.string_to_array(allowed, ',')) THEN
      RAISE EXCEPTION 'permission denied to create extension "%"', created.extname
        USING ERRCODE = 'insufficient_privilege',
              HINT = 'This extension is not specified in "rds.allowed_extensions".';
    END IF;
    IF EXISTS (SELECT 1 FROM rdsadmin.superuser_extensions s WHERE s.extname = created.extname)
       AND NOT pg_catalog.pg_has_role(created.extowner, 'rds_superuser', 'MEMBER') THEN
      RAISE EXCEPTION 'permission denied to create extension "%"', created.extname
        USING ERRCODE = 'insufficient_privilege',
              HINT = 'Must be superuser to create this extension.';
    END IF;
  END LOOP;
END
$fn$;
CREATE EVENT TRIGGER rds_note_extensions_before_create ON ddl_command_start
  WHEN TAG IN ('CREATE EXTENSION') EXECUTE FUNCTION rdsadmin.note_extensions_before_create();
CREATE EVENT TRIGGER rds_check_created_extensions ON ddl_command_end
  WHEN TAG IN ('CREATE EXTENSION') EXECUTE FUNCTION rdsadmin.check_created_extensions();
COMMIT;
"#;

/// Make the extensions of the container `name` the ones RDS offers (see the module docs):
/// `supported` are the ones RDS supports for its version, `allowed` the value of
/// [`ALLOWED_EXTENSIONS_PARAMETER`], and `database` the instance's first database.
async fn restrict_extensions(name: &str, supported: &[&str], allowed: &str, database: &str) -> Result<(), String> {
    let output = Command::new("docker")
        .args(["exec", "-u", "root", name, "sh", "-c", RESTRICT_EXTENSIONS, "sh"])
        .args(supported)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|error| format!("docker exec could not be started: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "restricting the extensions of {name} exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let superuser_extensions = String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let (container, value) = (name.to_string(), allowed.to_string());
    tokio::task::spawn_blocking(move || write_allowed_extensions(&container, &value))
        .await
        .map_err(|error| format!("the parameter task failed: {error}"))??;
    // template0 takes no connection, so it is opened for the time its objects are created:
    // a database created from it carries the triggers as one created from template1 does.
    run_admin_sql(name, "postgres", "ALTER DATABASE template0 ALLOW_CONNECTIONS true;\n").await?;
    let mut databases = vec!["template0", "template1", "postgres"];
    if !databases.contains(&database) {
        databases.push(database);
    }
    for target in databases {
        let script = format!(
            "\\set superuser_extensions {}\n{EXTENSION_TRIGGERS_SQL}",
            psql_literal(&superuser_extensions)
        );
        run_admin_sql(name, target, &script).await?;
    }
    // A template database is kept frozen, so a database copied from it starts with no
    // transaction ids to freeze.
    run_admin_sql(name, "template0", "VACUUM FREEZE;\n").await?;
    run_admin_sql(name, "postgres", "ALTER DATABASE template0 ALLOW_CONNECTIONS false;\n").await
}

/// Run `script` with `psql` as [`ADMIN_USER`] on `database` of the container `name`, over
/// its local socket, stopping at the first error.
async fn run_admin_sql(name: &str, database: &str, script: &str) -> Result<(), String> {
    let mut child = Command::new("docker")
        .args(["exec", "-i", name, "psql", "-q", "-X", "-v", "ON_ERROR_STOP=1", "-U", ADMIN_USER, "-d", database])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("docker exec could not be started: {error}"))?;
    let mut stdin = child.stdin.take().ok_or("docker exec has no standard input")?;
    stdin
        .write_all(script.as_bytes())
        .await
        .map_err(|error| format!("writing to psql: {error}"))?;
    drop(stdin);
    let output = child
        .wait_with_output()
        .await
        .map_err(|error| format!("waiting for psql: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "psql on {database} in {name} exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn log_password_outcome(name: &str, outcome: Result<(), String>) {
    if let Err(reason) = outcome {
        tracing::error!(
            container = %name,
            %reason,
            "the master password of the PostgreSQL container was not changed, so the old \
             password still opens a session on it"
        );
    }
}

/// `ALTER USER` in the container `name`, through `psql` as [`ADMIN_USER`], as RDS changes
/// the master password on its own behalf. The password travels on the standard input of
/// `psql` as a variable, never on a command line.
fn run_password_change(name: &str, username: &str, password: &str) -> Result<(), String> {
    use std::io::Write as _;
    let mut child = std::process::Command::new("docker")
        .args(["exec", "-i", name, "psql", "-v", "ON_ERROR_STOP=1", "-q", "-U", ADMIN_USER, "-d", "postgres"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("docker exec could not be started: {error}"))?;
    let script = format!(
        "\\set user {}\n\\set password {}\nALTER USER :\"user\" PASSWORD :'password';\n",
        psql_literal(username),
        psql_literal(password)
    );
    let mut stdin = child.stdin.take().ok_or("docker exec has no standard input")?;
    stdin
        .write_all(script.as_bytes())
        .map_err(|error| format!("writing to psql: {error}"))?;
    drop(stdin);
    let output = child
        .wait_with_output()
        .map_err(|error| format!("waiting for psql: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "psql in {name} exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

impl Drop for PostgresContainer {
    fn drop(&mut self) {
        // A container still starting has no id here yet; its start task removes it once
        // `docker run` answers (see [`PostgresContainer::start`]).
        if let Some(id) = self.container_id.get() {
            remove_container(id.clone());
        }
    }
}

/// `docker rm -f -v` the container `id`, on a thread of its own: removal must not block the
/// request that dropped the endpoint, and the thread also reaps the docker process.
fn remove_container(id: String) {
    std::thread::spawn(move || {
        match std::process::Command::new("docker")
            .args(["rm", "-f", "-v", &id])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
        {
            Ok(output) if output.status.success() => {
                tracing::debug!(container = %id, "removed the PostgreSQL container");
            }
            Ok(output) => tracing::warn!(
                container = %id,
                stderr = %String::from_utf8_lossy(&output.stderr).trim(),
                "docker rm of the PostgreSQL container failed"
            ),
            Err(error) => tracing::warn!(container = %id, %error, "docker rm could not be started"),
        }
    });
}

/// The roles the master user holds on RDS, created once the server accepts connections
/// (see the module docs). Run by `psql` as [`ADMIN_USER`] over the container's local socket,
/// in one transaction, with the names and the password set as psql variables before it.
const MASTER_ROLES_SQL: &str = "\\set ON_ERROR_STOP 1
BEGIN;
CREATE ROLE rds_superuser NOLOGIN;
CREATE ROLE rds_password NOLOGIN;
CREATE ROLE rds_replication NOLOGIN;
GRANT rds_password, rds_replication TO rds_superuser WITH ADMIN OPTION;
GRANT pg_monitor, pg_signal_backend TO rds_superuser;
CREATE ROLE :\"master\" LOGIN NOSUPERUSER INHERIT CREATEDB CREATEROLE NOREPLICATION PASSWORD :'password' VALID UNTIL 'infinity';
GRANT rds_superuser TO :\"master\" WITH ADMIN OPTION;
ALTER DATABASE :\"database\" OWNER TO :\"master\";
ALTER ROLE rdsadmin PASSWORD NULL;
COMMIT;
";

/// Create the master user as RDS does (see the module docs) in the container `name`, whose
/// first database is `database`. The password travels on the standard input of `psql`.
async fn create_master_roles(name: &str, username: &str, password: &str, database: &str) -> Result<(), String> {
    let mut child = Command::new("docker")
        .args(["exec", "-i", name, "psql", "-q", "-X", "-U", ADMIN_USER, "-d", "postgres"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("docker exec could not be started: {error}"))?;
    let script = format!(
        "\\set master {}\n\\set password {}\n\\set database {}\n{MASTER_ROLES_SQL}",
        psql_literal(username),
        psql_literal(password),
        psql_literal(database)
    );
    let mut stdin = child.stdin.take().ok_or("docker exec has no standard input")?;
    stdin
        .write_all(script.as_bytes())
        .await
        .map_err(|error| format!("writing to psql: {error}"))?;
    drop(stdin);
    let output = child
        .wait_with_output()
        .await
        .map_err(|error| format!("waiting for psql: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "creating the master user {username} in {name}: psql exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

/// A password for [`ADMIN_USER`] while the image initializes the cluster, read from the
/// kernel's random source. It stops opening a session once [`create_master_roles`] removes
/// it, and is never logged.
fn initial_admin_password() -> Result<String, String> {
    use std::io::Read as _;
    let mut bytes = [0u8; 24];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut bytes))
        .map_err(|error| format!("reading /dev/urandom: {error}"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// A psql meta-command argument: single-quoted, where psql reads `''` as a quote and `\\`
/// as a backslash.
fn psql_literal(value: &str) -> String {
    format!("'{}'", value.replace('\\', "\\\\").replace('\'', "''"))
}

/// `docker run` the container, then wait until the server accepts TCP connections inside
/// it. Answers the loopback address Docker published.
/// `started` receives the container's id as soon as `docker run` answers it, and the wait
/// ends early once `abandoned` says nobody waits for the container any more.
async fn run_container(
    spec: &ContainerSpec,
    started: &std::sync::OnceLock<String>,
    abandoned: impl Fn() -> bool,
) -> Result<SocketAddr, String> {
    free_container_name(&spec.name).await?;
    let database = spec.database.clone().unwrap_or_else(|| "postgres".to_string());
    if spec.master_username.eq_ignore_ascii_case(ADMIN_USER) {
        return Err(format!("the master user cannot be {ADMIN_USER}, which RDS reserves for itself"));
    }
    let supported = supported_extensions(&spec.major_version).ok_or_else(|| {
        format!(
            "no list of the extensions RDS supports is pinned for PostgreSQL {}",
            spec.major_version
        )
    })?;
    let admin_password = initial_admin_password()?;
    let output = Command::new("docker")
        .args([
            "run",
            "-d",
            "--name",
            &spec.name,
            "--label",
            CONTAINER_LABEL,
            // The values come from this process's environment, so the password is on no
            // command line.
            "-e",
            "POSTGRES_USER",
            "-e",
            "POSTGRES_PASSWORD",
            "-e",
            "POSTGRES_DB",
            "-p",
            "127.0.0.1::5432",
            &spec.image,
            // What the default DB parameter group of RDS for PostgreSQL 11 and later preloads
            // ("Using PostgreSQL extensions with Amazon RDS for PostgreSQL", Amazon RDS User
            // Guide), so pg_stat_statements collects once its extension is created.
            "-c",
            "shared_preload_libraries=pg_stat_statements",
        ])
        .env("POSTGRES_USER", ADMIN_USER)
        .env("POSTGRES_PASSWORD", &admin_password)
        .env("POSTGRES_DB", &database)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|error| format!("docker run could not be started: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "docker run {} exited with {}: {}",
            spec.image,
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let id = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !id.is_empty() {
        let _ = started.set(id);
    }
    let address = published_address(&spec.name).await?;
    // The image's entrypoint first runs a server on the Unix socket only, to initialize the
    // database, then restarts it on TCP: a TCP check inside the container passes only for
    // the server clients reach.
    let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
    loop {
        if abandoned() {
            return Err(format!("{} was dropped while it started", spec.name));
        }
        let probe = Command::new("docker")
            .args(["exec", &spec.name, "pg_isready", "-q", "-h", "127.0.0.1", "-p", "5432", "-U", ADMIN_USER])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map_err(|error| format!("docker exec pg_isready could not be started: {error}"))?;
        if probe.success() {
            create_master_roles(&spec.name, &spec.master_username, &spec.master_password, &database).await?;
            restrict_extensions(&spec.name, &supported, &spec.allowed_extensions, &database).await?;
            tracing::info!(container = %spec.name, image = %spec.image, %address, "the PostgreSQL container accepts connections");
            return Ok(address);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("{} did not accept connections within {READY_TIMEOUT:?}", spec.name));
        }
        tokio::time::sleep(READY_POLL).await;
    }
}

/// How long a container name may stay taken by a container being removed.
const NAME_RELEASE_TIMEOUT: Duration = Duration::from_secs(60);

/// Remove the container named `name`, if any, and wait until Docker holds none of that
/// name. A container of the same name is one an earlier emulator left behind, or one a
/// dropped [`PostgresContainer`] of this process is still removing (its removal runs on a
/// thread of its own); while Docker removes it, `docker rm -f` answers that the removal is
/// in progress and `docker run --name` would fail because the name is taken.
async fn free_container_name(name: &str) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + NAME_RELEASE_TIMEOUT;
    loop {
        let _ = Command::new("docker")
            .args(["rm", "-f", "-v", name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
        let held = Command::new("docker")
            .args(["container", "inspect", name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map_err(|error| format!("docker container inspect could not be started: {error}"))?;
        if !held.success() {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("container name {name} was still in use after {NAME_RELEASE_TIMEOUT:?}"));
        }
        tokio::time::sleep(READY_POLL).await;
    }
}

/// The loopback address Docker published the container's PostgreSQL port on.
async fn published_address(name: &str) -> Result<SocketAddr, String> {
    let output = Command::new("docker")
        .args(["port", name, CONTAINER_PORT])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|error| format!("docker port could not be started: {error}"))?;
    let listed = String::from_utf8_lossy(&output.stdout);
    parse_published_address(&listed).ok_or_else(|| {
        format!(
            "docker port {name} {CONTAINER_PORT} named no IPv4 address: {:?} {}",
            listed.trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        )
    })
}

/// The first IPv4 `address:port` line of `docker port` output.
#[must_use]
pub fn parse_published_address(listed: &str) -> Option<SocketAddr> {
    listed
        .lines()
        .filter_map(|line| line.trim().parse::<SocketAddr>().ok())
        .find(SocketAddr::is_ipv4)
}

/// How long a session waits for a container that is still starting before it is refused
/// as a server that is starting up.
const SESSION_READY_WAIT: Duration = Duration::from_secs(30);

/// The handler of a container-backed DB instance's endpoint.
pub struct PostgresContainerProxy {
    pub(super) container: Arc<PostgresContainer>,
    /// What the in-process engine admits a session against: the store, the instance, the
    /// core's TLS server and the run a reboot or a stop bumps.
    pub(super) context: super::wire_session::SessionContext,
    /// The account's EC2 store, whose security groups decide which sources may connect
    /// (`service_com_amazonaws_ec2_amazonec2::state::connection_firewall`). `None` when the
    /// engine holds no EC2.
    pub(super) firewall: Option<::engine::ServiceState<::service_com_amazonaws_ec2_amazonec2::state::ComAmazonawsEc2Amazonec2State>>,
}

/// Whether the DB instance's VPC security groups refuse a connection from `peer`: only a
/// verdict of the groups refuses, and an undecided question (a source no network interface
/// of the account holds, a group EC2 does not hold) lets the connection through.
fn refused_by_security_groups(
    context: &super::wire_session::SessionContext,
    firewall: Option<&::engine::ServiceState<::service_com_amazonaws_ec2_amazonec2::state::ComAmazonawsEc2Amazonec2State>>,
    peer: Option<SocketAddr>,
) -> bool {
    let (Some(firewall), Some(peer)) = (firewall, peer) else {
        return false;
    };
    let super::wire_session::SessionTarget::DbInstance { region, resource_id } = &context.target else {
        return false;
    };
    let guarded = {
        let store = context.state.lock();
        store
            .instance_by_resource_id(region, resource_id)
            .map(|record| (record.vpc_security_group_ids.clone(), record.endpoint_port))
    };
    let Some((groups, port)) = guarded else {
        return false;
    };
    let store = firewall.lock();
    ::service_com_amazonaws_ec2_amazonec2::state::connection_firewall::store_admits_connection(&store, &groups, peer.ip(), port)
        == Some(false)
}

impl ::emulator_server::NativeHandler for PostgresContainerProxy {
    fn serve(&self, conn: ::emulator_server::ListenerConn) -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        let container = Arc::clone(&self.container);
        let context = self.context.clone();
        let firewall = self.firewall.clone();
        Box::pin(async move {
            let name = container.name().to_string();
            // fork: a connection the instance's security groups do not admit is closed before
            // anything is read from it, as a dropped SYN never reaches the server on AWS.
            let peer = ::emulator_server::connection_peer();
            let refused = refused_by_security_groups(&context, firewall.as_ref(), peer);
            tracing::debug!(container = %name, ?peer, refused, "the DB instance's security groups judged a connection");
            if refused {
                tracing::warn!(container = %name, ?peer, "the DB instance's security groups do not admit this connection");
                drop(conn);
                return;
            }
            if let Err(error) = proxy_session(context, container, conn).await {
                tracing::debug!(container = %name, %error, "a proxied PostgreSQL session ended with an error");
            }
        })
    }
}

/// One client connection: the requests before the startup message, the admission checks,
/// then the bytes passed on to the container until either side closes.
async fn proxy_session(
    context: super::wire_session::SessionContext,
    container: Arc<PostgresContainer>,
    conn: ::emulator_server::ListenerConn,
) -> std::io::Result<()> {
    use super::pg_wire::{fatal, read_startup, CANCEL_REQUEST_CODE, GSSENC_REQUEST_CODE, PROTOCOL_VERSION_3, SSL_REQUEST_CODE};
    let mut conn = conn;
    let mut encrypted = false;
    let startup = loop {
        let body = read_startup(&mut conn).await?;
        let code = i32::from_be_bytes([
            *body.first().unwrap_or(&0),
            *body.get(1).unwrap_or(&0),
            *body.get(2).unwrap_or(&0),
            *body.get(3).unwrap_or(&0),
        ]);
        match code {
            SSL_REQUEST_CODE if body.len() == 4 && !encrypted => {
                conn.write_all(b"S").await?;
                conn.flush().await?;
                let (upgraded, _alpn) = context.upgrader.accept(conn, None).await?;
                conn = upgraded;
                encrypted = true;
                continue;
            }
            GSSENC_REQUEST_CODE if body.len() == 4 => {
                conn.write_all(b"N").await?;
                conn.flush().await?;
                continue;
            }
            // A cancel request names a backend of the container's own server, so it goes
            // to that server as it came.
            CANCEL_REQUEST_CODE => {
                let address = container.ready().await.map_err(std::io::Error::other)?;
                let mut upstream = tokio::net::TcpStream::connect(address).await?;
                upstream.write_all(&framed(&body)).await?;
                return upstream.shutdown().await;
            }
            PROTOCOL_VERSION_3 => break body,
            _ => {
                return fatal(&mut conn, "0A000", &format!("unsupported startup request {code}")).await;
            }
        }
    };
    let Some(facts) = context.endpoint_facts() else {
        return fatal(&mut conn, "57P03", "the database system is starting up").await;
    };
    let parameters = super::pg_wire::startup_parameters(startup.get(4..).unwrap_or_default());
    let user = parameters
        .iter()
        .find(|(key, _)| key == "user")
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    let database = parameters
        .iter()
        .find(|(key, _)| key == "database")
        .map(|(_, value)| value.clone());
    if let Err(refusal) = super::wire_session::precheck(&facts, encrypted) {
        let (code, message) = super::pg_wire::refusal_sentence(&refusal, &facts, &user, database.as_deref());
        return fatal(&mut conn, code, &message).await;
    }
    let address = match tokio::time::timeout(SESSION_READY_WAIT, container.ready()).await {
        Ok(Ok(address)) => address,
        Ok(Err(reason)) => {
            tracing::warn!(container = %container.name(), %reason, "the PostgreSQL container is not running");
            return fatal(&mut conn, "57P01", "the database system is not running").await;
        }
        Err(_) => return fatal(&mut conn, "57P03", "the database system is starting up").await,
    };
    let mut upstream = tokio::net::TcpStream::connect(address).await?;
    upstream.write_all(&framed(&startup)).await?;
    let mut generation = context.generation.clone();
    generation.borrow_and_update();
    tokio::select! {
        copied = tokio::io::copy_bidirectional(&mut conn, &mut upstream) => {
            copied?;
        }
        _ = generation.changed() => {
            tracing::info!(container = %container.name(), "the DB instance rebooted or stopped, so an open session was severed");
        }
    }
    Ok(())
}

/// A startup-phase packet as it travels: its length (itself included), then its body.
fn framed(body: &[u8]) -> Vec<u8> {
    let length = i32::try_from(body.len() + 4).unwrap_or(i32::MAX);
    let mut packet = Vec::with_capacity(body.len() + 4);
    packet.extend_from_slice(&length.to_be_bytes());
    packet.extend_from_slice(body);
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_docker_turns_the_container_backend_on() {
        assert!(docker_backend_enabled(Some("docker")));
        assert!(docker_backend_enabled(Some(" Docker ")));
        assert!(!docker_backend_enabled(None));
        assert!(!docker_backend_enabled(Some("sqlite")));
        assert!(!docker_backend_enabled(Some("")));
    }

    #[test]
    fn the_image_tag_is_the_major_version() {
        assert_eq!(image_for("postgres", Some("16.4")), "postgres:16");
        assert_eq!(image_for("postgres", Some("17")), "postgres:17");
        assert_eq!(image_for("mirror/postgres", None), "mirror/postgres:17");
        assert_eq!(image_for("postgres", Some("")), "postgres:17");
    }

    #[test]
    fn every_major_version_an_instance_runs_has_its_supported_extensions() {
        for major in ["11", "12", "13", "14", "15", "16", "17", "18"] {
            let supported = supported_extensions(major).unwrap_or_else(|| panic!("no list for {major}"));
            assert!(supported.contains(&"plpgsql"), "{major}: {supported:?}");
            assert!(supported.contains(&"pgcrypto"), "{major}: {supported:?}");
        }
        assert_eq!(supported_extensions("9"), None);
    }

    #[test]
    fn rds_supports_pg_stat_statements_and_not_file_fdw() {
        let supported = supported_extensions("16").expect("a list for 16");
        assert!(supported.contains(&"pg_stat_statements"));
        assert!(supported.contains(&"vector"));
        assert!(!supported.contains(&"file_fdw"));
        assert!(supported.contains(&"autoinc"), "contrib-spi rows lose their label: {supported:?}");
    }

    #[test]
    fn the_allowed_extensions_setting_is_quoted_for_the_configuration_file() {
        assert_eq!(allowed_extensions_setting("*"), "rds.allowed_extensions = '*'\n");
        assert_eq!(
            allowed_extensions_setting(r"a'b\c"),
            "rds.allowed_extensions = 'a''b\\\\c'\n"
        );
    }

    #[test]
    fn the_major_version_is_the_part_before_the_first_dot() {
        assert_eq!(major_version(Some("16.4")), "16");
        assert_eq!(major_version(Some(" 18 ")), "18");
        assert_eq!(major_version(None), DEFAULT_MAJOR_VERSION);
    }

    #[test]
    fn a_container_name_is_a_valid_docker_name() {
        assert_eq!(container_name("db-ABC123"), "aws-emulator-rds-db-abc123");
        assert_eq!(container_name("db-a/b"), "aws-emulator-rds-db-a-b");
    }

    #[test]
    fn the_published_ipv4_address_is_read_from_docker_port() {
        assert_eq!(
            parse_published_address("127.0.0.1:49153\n[::1]:49153\n"),
            Some("127.0.0.1:49153".parse().unwrap())
        );
        assert_eq!(parse_published_address(""), None);
    }

    #[test]
    fn a_startup_packet_is_framed_with_its_length() {
        assert_eq!(framed(&[1, 2]), vec![0, 0, 0, 6, 1, 2]);
    }

    #[test]
    fn the_initial_admin_password_is_random_hex() {
        let first = initial_admin_password().expect("a password");
        let second = initial_admin_password().expect("a password");
        assert_eq!(first.len(), 48);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(first, second);
    }

    #[test]
    fn a_psql_literal_escapes_quotes_and_backslashes() {
        assert_eq!(psql_literal(r"a'b\c"), r"'a''b\\c'");
    }

    #[test]
    fn the_password_is_redacted_from_debug_output() {
        let spec = ContainerSpec {
            name: "n".to_string(),
            image: "postgres:17".to_string(),
            master_username: "app".to_string(),
            master_password: "hunter2".to_string(),
            database: None,
            major_version: "17".to_string(),
            allowed_extensions: EVERY_EXTENSION.to_string(),
        };
        assert!(!format!("{spec:?}").contains("hunter2"));
    }
}
