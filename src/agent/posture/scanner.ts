import type {
  DbEngine,
  DbTarget,
  PostureScanFindingInput,
  PostureScanMode,
  PostureScanReport,
} from '../../server/types.ts';
import type { DatabaseExecutionAdapter } from '../adapters/types.ts';

/**
 * Static, strictly read-only catalog queries for real PostgreSQL security posture inspection
 * (T-0703 / FND-014). Zero user input is ever interpolated into these statements.
 */
export const POSTGRES_POSTURE_QUERIES = {
  ssl: "SELECT setting FROM pg_settings WHERE name = 'ssl'",
  password_encryption: "SELECT setting FROM pg_settings WHERE name = 'password_encryption'",
  log_statement: "SELECT setting FROM pg_settings WHERE name = 'log_statement'",
  superusers: 'SELECT rolname FROM pg_roles WHERE rolsuper = true ORDER BY rolname',
  public_create: "SELECT has_schema_privilege('public', 'public', 'CREATE') AS public_can_create",
} as const;

/**
 * Static, strictly read-only catalog queries for real MySQL security posture inspection
 * (T-0703 / FND-014). Zero user input is ever interpolated into these statements.
 */
export const MYSQL_POSTURE_QUERIES = {
  require_secure_transport: "SHOW VARIABLES LIKE 'require_secure_transport'",
  anonymous_users: "SELECT User AS user_name, Host AS host_name FROM mysql.user WHERE User = ''",
  wildcard_hosts: "SELECT User AS user_name, Host AS host_name FROM mysql.user WHERE Host = '%'",
  super_priv: "SELECT User AS user_name, Host AS host_name FROM mysql.user WHERE Super_priv = 'Y'",
} as const;

export interface PostgresCatalogSnapshot {
  ssl?: string | null;
  passwordEncryption?: string | null;
  logStatement?: string | null;
  superusers?: string[];
  publicCanCreate?: boolean | null;
  queryErrors?: Record<string, string>;
}

export interface MysqlCatalogSnapshot {
  requireSecureTransport?: string | null;
  anonymousUsers?: Array<{ user: string; host: string }>;
  wildcardHostAccounts?: Array<{ user: string; host: string }>;
  superPrivAccounts?: Array<{ user: string; host: string }>;
  queryErrors?: Record<string, string>;
}

export interface PostureTargetDescriptor {
  id?: string;
  name: string;
  engine: DbEngine;
  tls_mode: DbTarget['tls_mode'];
}

function buildTlsConfigurationFinding(
  target: PostureTargetDescriptor,
  scanMode: PostureScanMode,
  serverTlsObserved?: { setting: string | null; label: string }
): PostureScanFindingInput {
  const prefix = target.engine.toUpperCase();
  const serverTlsOff =
    serverTlsObserved !== undefined &&
    serverTlsObserved.setting !== null &&
    !['on', 'true', '1'].includes(serverTlsObserved.setting.trim().toLowerCase());

  if (target.tls_mode === 'disable' || serverTlsOff) {
    return {
      check_code: `${prefix}_TLS_DISABLED`,
      title: serverTlsOff
        ? `${target.engine.toUpperCase()} server TLS enforcement is disabled (${serverTlsObserved?.label}=${serverTlsObserved?.setting})`
        : `TLS transport disabled on ${target.engine} target '${target.name}'`,
      severity: 'CRITICAL',
      status: 'OPEN',
      remediation:
        'Enforce TLS verify-full on the target registration and enable server-side TLS enforcement (PostgreSQL ssl=on / MySQL require_secure_transport=ON).',
      evidence: {
        scan_mode: scanMode,
        configured_tls_mode: target.tls_mode,
        ...(serverTlsObserved
          ? { [serverTlsObserved.label]: serverTlsObserved.setting }
          : {}),
        recommended_tls_mode: 'verify-full',
      },
    };
  }

  if (target.tls_mode === 'require') {
    return {
      check_code: `${prefix}_TLS_VERIFY_FULL`,
      title: `Target '${target.name}' uses TLS 'require' instead of 'verify-full'`,
      severity: 'MEDIUM',
      status: 'OPEN',
      remediation:
        'Configure the database CA bundle in the customer edge agent and upgrade tls_mode to verify-full to prevent hostname spoofing.',
      evidence: {
        scan_mode: scanMode,
        configured_tls_mode: target.tls_mode,
        ...(serverTlsObserved
          ? { [serverTlsObserved.label]: serverTlsObserved.setting }
          : {}),
        recommended_tls_mode: 'verify-full',
      },
    };
  }

  return {
    check_code: `${prefix}_TLS_ENFORCED`,
    title: `TLS certificate verification active (${target.tls_mode}) on '${target.name}'`,
    severity: 'LOW',
    status: 'RESOLVED',
    remediation: 'No action required; TLS transport enforcement is properly configured.',
    evidence: {
      scan_mode: scanMode,
      configured_tls_mode: target.tls_mode,
      ...(serverTlsObserved
        ? { [serverTlsObserved.label]: serverTlsObserved.setting }
        : {}),
    },
  };
}

/**
 * Deterministic evaluator over real PostgreSQL pg_catalog / pg_settings query outputs.
 * Produces zero fabricated values; every finding reflects actual observed catalog rows.
 */
export function evaluatePostgresCatalogPosture(
  target: PostureTargetDescriptor,
  snapshot: PostgresCatalogSnapshot
): PostureScanReport {
  const findings: PostureScanFindingInput[] = [];
  const errors = snapshot.queryErrors ?? {};

  // 1. TLS enforcement (target config + pg_settings.ssl)
  findings.push(
    buildTlsConfigurationFinding(target, 'LIVE_CATALOG', {
      label: 'pg_settings_ssl',
      setting: snapshot.ssl ?? null,
    })
  );

  // 2. Superuser role audit (pg_roles)
  if (Array.isArray(snapshot.superusers)) {
    const count = snapshot.superusers.length;
    findings.push({
      check_code: 'PG_SUPERUSER_COUNT',
      title:
        count > 1
          ? `Multiple PostgreSQL SUPERUSER roles detected (${count} active)`
          : `PostgreSQL SUPERUSER role count within threshold (${count} active)`,
      severity: count > 1 ? 'HIGH' : 'LOW',
      status: count > 1 ? 'OPEN' : 'RESOLVED',
      remediation:
        count > 1
          ? 'Revoke SUPERUSER from non-breakglass roles and route routine operations through dg_read and dg_write.'
          : 'No action required; only a single breakglass SUPERUSER role is active.',
      evidence: {
        scan_mode: 'LIVE_CATALOG',
        source: 'pg_roles',
        superuser_count: count,
        threshold: 1,
        roles: snapshot.superusers,
      },
    });
  } else if (errors.superusers) {
    findings.push({
      check_code: 'PG_SUPERUSER_CHECK_INACCESSIBLE',
      title: 'Unable to query pg_roles for SUPERUSER audit with current dg_read privileges',
      severity: 'LOW',
      status: 'OPEN',
      remediation: 'Grant read-only catalog inspection on pg_roles to the dg_read role.',
      evidence: {
        scan_mode: 'LIVE_CATALOG',
        source: 'pg_roles',
        error: errors.superusers,
      },
    });
  }

  // 3. PUBLIC schema CREATE privilege check
  if (typeof snapshot.publicCanCreate === 'boolean') {
    findings.push({
      check_code: 'PG_PUBLIC_SCHEMA_CREATE',
      title: snapshot.publicCanCreate
        ? 'PUBLIC role holds CREATE privilege on public schema'
        : 'PUBLIC role CREATE privilege on public schema is revoked',
      severity: snapshot.publicCanCreate ? 'MEDIUM' : 'LOW',
      status: snapshot.publicCanCreate ? 'OPEN' : 'RESOLVED',
      remediation: snapshot.publicCanCreate
        ? 'Execute REVOKE CREATE ON SCHEMA public FROM PUBLIC to harden against object-shadowing attacks.'
        : 'No action required; public schema CREATE privilege is hardened.',
      evidence: {
        scan_mode: 'LIVE_CATALOG',
        source: 'has_schema_privilege',
        public_can_create: snapshot.publicCanCreate,
      },
    });
  }

  // 4. Password encryption algorithm (pg_settings.password_encryption)
  if (typeof snapshot.passwordEncryption === 'string' && snapshot.passwordEncryption.length > 0) {
    const isScram = snapshot.passwordEncryption.toLowerCase() === 'scram-sha-256';
    findings.push({
      check_code: 'PG_PASSWORD_ENCRYPTION_WEAK',
      title: isScram
        ? 'PostgreSQL password_encryption uses scram-sha-256'
        : `PostgreSQL password_encryption is '${snapshot.passwordEncryption}' instead of 'scram-sha-256'`,
      severity: isScram ? 'LOW' : 'HIGH',
      status: isScram ? 'RESOLVED' : 'OPEN',
      remediation: isScram
        ? 'No action required; SCRAM-SHA-256 authentication is configured.'
        : "Set password_encryption = 'scram-sha-256' in postgresql.conf and rotate legacy MD5 role passwords.",
      evidence: {
        scan_mode: 'LIVE_CATALOG',
        source: 'pg_settings',
        password_encryption: snapshot.passwordEncryption,
        recommended: 'scram-sha-256',
      },
    });
  }

  // 5. Audit logging setting (pg_settings.log_statement)
  if (typeof snapshot.logStatement === 'string' && snapshot.logStatement.length > 0) {
    const isMinimal = snapshot.logStatement.toLowerCase() === 'none';
    findings.push({
      check_code: 'PG_AUDIT_LOGGING_MINIMAL',
      title: isMinimal
        ? "PostgreSQL log_statement is set to 'none'"
        : `PostgreSQL log_statement active ('${snapshot.logStatement}')`,
      severity: isMinimal ? 'MEDIUM' : 'LOW',
      status: isMinimal ? 'OPEN' : 'RESOLVED',
      remediation: isMinimal
        ? "Enable log_statement = 'ddl' or 'mod' (or enable pgaudit) so direct out-of-band database changes remain auditable."
        : 'No action required; database statement logging is active.',
      evidence: {
        scan_mode: 'LIVE_CATALOG',
        source: 'pg_settings',
        log_statement: snapshot.logStatement,
      },
    });
  }

  return {
    scan_mode: 'LIVE_CATALOG',
    engine: target.engine,
    note: `Inspected live PostgreSQL system catalogs (pg_settings, pg_roles, schema privileges) via authenticated edge agent.`,
    findings,
  };
}

/**
 * Deterministic evaluator over real MySQL system variable & mysql.user outputs.
 * Produces zero fabricated values; every finding reflects actual observed rows.
 */
export function evaluateMysqlCatalogPosture(
  target: PostureTargetDescriptor,
  snapshot: MysqlCatalogSnapshot
): PostureScanReport {
  const findings: PostureScanFindingInput[] = [];
  const errors = snapshot.queryErrors ?? {};

  // 1. TLS enforcement (target config + require_secure_transport)
  findings.push(
    buildTlsConfigurationFinding(target, 'LIVE_CATALOG', {
      label: 'require_secure_transport',
      setting: snapshot.requireSecureTransport ?? null,
    })
  );

  // 2. Anonymous accounts (mysql.user WHERE User = '')
  if (Array.isArray(snapshot.anonymousUsers)) {
    const count = snapshot.anonymousUsers.length;
    findings.push({
      check_code: 'MYSQL_ANONYMOUS_USERS',
      title:
        count > 0
          ? `MySQL anonymous user account(s) detected (${count})`
          : 'No MySQL anonymous user accounts detected',
      severity: count > 0 ? 'CRITICAL' : 'LOW',
      status: count > 0 ? 'OPEN' : 'RESOLVED',
      remediation:
        count > 0
          ? "Remove anonymous accounts via DROP USER ''@'<host>'; and FLUSH PRIVILEGES."
          : 'No action required; no anonymous MySQL accounts exist.',
      evidence: {
        scan_mode: 'LIVE_CATALOG',
        source: 'mysql.user',
        anonymous_user_count: count,
        accounts: snapshot.anonymousUsers,
      },
    });
  } else if (errors.anonymous_users) {
    findings.push({
      check_code: 'MYSQL_USER_CATALOG_INACCESSIBLE',
      title: 'dg_read role lacks SELECT on mysql.user for account posture checks',
      severity: 'LOW',
      status: 'OPEN',
      remediation: 'Grant read-only SELECT on mysql.user (or restricted security view) to dg_read to audit anonymous and wildcard accounts.',
      evidence: {
        scan_mode: 'LIVE_CATALOG',
        source: 'mysql.user',
        error: errors.anonymous_users,
      },
    });
  }

  // 3. Wildcard host accounts (Host = '%')
  if (Array.isArray(snapshot.wildcardHostAccounts)) {
    const count = snapshot.wildcardHostAccounts.length;
    findings.push({
      check_code: 'MYSQL_WILDCARD_HOST_ACCOUNTS',
      title:
        count > 0
          ? `MySQL accounts allow wildcard host '%' (${count} account(s))`
          : 'No MySQL wildcard host accounts detected',
      severity: count > 0 ? 'HIGH' : 'LOW',
      status: count > 0 ? 'OPEN' : 'RESOLVED',
      remediation:
        count > 0
          ? "Restrict MySQL account host bindings from '%' to explicit VPC subnets or edge agent CIDR blocks."
          : 'No action required; all MySQL accounts are host-restricted.',
      evidence: {
        scan_mode: 'LIVE_CATALOG',
        source: 'mysql.user',
        wildcard_count: count,
        accounts: snapshot.wildcardHostAccounts,
      },
    });
  }

  // 4. SUPER privilege grants (Super_priv = 'Y')
  if (Array.isArray(snapshot.superPrivAccounts)) {
    const count = snapshot.superPrivAccounts.length;
    findings.push({
      check_code: 'MYSQL_SUPER_PRIVILEGES',
      title:
        count > 1
          ? `Multiple MySQL accounts hold SUPER privilege (${count} accounts)`
          : `MySQL SUPER privilege grants within threshold (${count} account)`,
      severity: count > 1 ? 'HIGH' : 'LOW',
      status: count > 1 ? 'OPEN' : 'RESOLVED',
      remediation:
        count > 1
          ? 'Revoke SUPER from application and operator users; route operations through dg_read and dg_write.'
          : 'No action required; SUPER privilege is strictly limited.',
      evidence: {
        scan_mode: 'LIVE_CATALOG',
        source: 'mysql.user',
        super_priv_count: count,
        threshold: 1,
        accounts: snapshot.superPrivAccounts,
      },
    });
  }

  return {
    scan_mode: 'LIVE_CATALOG',
    engine: target.engine,
    note: 'Inspected live MySQL system variables and mysql.user catalog via authenticated edge agent.',
    findings,
  };
}

/**
 * Honest fallback report when no live PostgreSQL/MySQL catalog connection is available
 * (sandbox SQLite demo agent, offline agent, or unsupported engine like mssql/mongodb/redis).
 * Evaluates ONLY real registered target configuration metadata (TLS mode) and emits an
 * explicit capability notice — NEVER fabricates superuser counts, WAL lags, or ACL flags.
 */
export function buildHonestFallbackPosture(
  target: PostureTargetDescriptor,
  mode: 'SANDBOX_LIMITED' | 'INTEGRATION_REQUIRED',
  detailNote?: string
): PostureScanReport {
  const prefix = target.engine.toUpperCase();
  const findings: PostureScanFindingInput[] = [buildTlsConfigurationFinding(target, mode)];

  if (mode === 'INTEGRATION_REQUIRED') {
    const note =
      detailNote ??
      `Live catalog posture inspection currently supports PostgreSQL and MySQL via standalone dataguard-agent. Engine '${target.engine}' requires a dedicated posture integration.`;
    findings.push({
      check_code: `${prefix}_CATALOG_INTEGRATION_REQUIRED`,
      title: `Live ${target.engine.toUpperCase()} catalog inspection not yet implemented (INTEGRATION_REQUIRED)`,
      severity: 'LOW',
      status: 'OPEN',
      remediation:
        'Only registered target TLS settings were checked. Configure a supported PostgreSQL or MySQL DSN on standalone dataguard-agent for live system catalog inspection.',
      evidence: {
        scan_mode: 'INTEGRATION_REQUIRED',
        engine: target.engine,
        supported_live_engines: ['postgres', 'mysql'],
        note,
      },
    });
    return {
      scan_mode: 'INTEGRATION_REQUIRED',
      engine: target.engine,
      note,
      findings,
    };
  }

  const note =
    detailNote ??
    `Connected edge agent is running in sandbox mode without a live ${target.engine} DSN. Only registered target TLS configuration was verified; no live catalog checks were fabricated.`;
  findings.push({
    check_code: `${prefix}_LIVE_CATALOG_UNAVAILABLE`,
    title: `Live ${target.engine.toUpperCase()} catalog scan unavailable in sandbox mode (SANDBOX_LIMITED)`,
    severity: 'LOW',
    status: 'OPEN',
    remediation:
      'Connect standalone dataguard-agent with a real DG_TARGET_<ALIAS>_READ_DSN to execute read-only pg_catalog / mysql.user security checks.',
    evidence: {
      scan_mode: 'SANDBOX_LIMITED',
      engine: target.engine,
      note,
    },
  });

  return {
    scan_mode: 'SANDBOX_LIMITED',
    engine: target.engine,
    note,
    findings,
  };
}

function readSingleValue(
  rows: Record<string, unknown>[],
  preferredKeys: string[]
): string | null {
  if (!rows || rows.length === 0) return null;
  const first = rows[0];
  for (const key of preferredKeys) {
    if (first[key] !== undefined && first[key] !== null) {
      return String(first[key]);
    }
  }
  const firstVal = Object.values(first)[0];
  return firstVal !== undefined && firstVal !== null ? String(firstVal) : null;
}

/**
 * Executes static read-only catalog queries against a real DatabaseExecutionAdapter
 * inside standalone dataguard-agent and returns an honest PostureScanReport.
 */
export async function executeLivePostureScan(
  target: PostureTargetDescriptor,
  adapter: DatabaseExecutionAdapter | null
): Promise<PostureScanReport> {
  if (target.engine !== 'postgres' && target.engine !== 'mysql') {
    return buildHonestFallbackPosture(target, 'INTEGRATION_REQUIRED');
  }

  if (!adapter) {
    return buildHonestFallbackPosture(
      target,
      'INTEGRATION_REQUIRED',
      `No local read-only DSN adapter configured on edge agent for target '${target.name}'. Configure DG_TARGET_<ALIAS>_READ_DSN to enable live catalog posture scanning.`
    );
  }

  if (adapter.executionMode !== 'LIVE_ADAPTER') {
    return buildHonestFallbackPosture(target, 'SANDBOX_LIMITED');
  }

  if (target.engine === 'postgres' && adapter.engine === 'postgres') {
    const queryErrors: Record<string, string> = {};
    const runPg = async (key: keyof typeof POSTGRES_POSTURE_QUERIES) => {
      const res = await adapter.execute({
        sql: POSTGRES_POSTURE_QUERIES[key],
        dialect: 'postgres',
        roleType: 'read',
        timeoutMs: 5_000,
        lockTimeoutMs: 2_000,
        maxRows: 200,
      });
      if (!res.ok) {
        queryErrors[key] = res.error ?? 'Catalog query failed';
        return null;
      }
      return res.rows;
    };

    const [sslRows, pwdRows, logRows, superRows, pubRows] = await Promise.all([
      runPg('ssl'),
      runPg('password_encryption'),
      runPg('log_statement'),
      runPg('superusers'),
      runPg('public_create'),
    ]);

    const pubVal = pubRows ? readSingleValue(pubRows, ['public_can_create']) : null;
    const publicCanCreate =
      pubVal === null ? null : ['true', 't', '1'].includes(pubVal.toLowerCase());

    return evaluatePostgresCatalogPosture(target, {
      ssl: sslRows ? readSingleValue(sslRows, ['setting']) : null,
      passwordEncryption: pwdRows ? readSingleValue(pwdRows, ['setting']) : null,
      logStatement: logRows ? readSingleValue(logRows, ['setting']) : null,
      superusers: superRows
        ? superRows.map((r) => String(r.rolname ?? Object.values(r)[0] ?? ''))
        : undefined,
      publicCanCreate,
      queryErrors,
    });
  }

  if (target.engine === 'mysql' && adapter.engine === 'mysql') {
    const queryErrors: Record<string, string> = {};
    const runMysql = async (key: keyof typeof MYSQL_POSTURE_QUERIES) => {
      const res = await adapter.execute({
        sql: MYSQL_POSTURE_QUERIES[key],
        dialect: 'mysql',
        roleType: 'read',
        timeoutMs: 5_000,
        lockTimeoutMs: 2_000,
        maxRows: 200,
      });
      if (!res.ok) {
        queryErrors[key] = res.error ?? 'Catalog query failed';
        return null;
      }
      return res.rows;
    };

    const [tlsRows, anonRows, wildRows, superRows] = await Promise.all([
      runMysql('require_secure_transport'),
      runMysql('anonymous_users'),
      runMysql('wildcard_hosts'),
      runMysql('super_priv'),
    ]);

    const mapAccounts = (rows: Record<string, unknown>[] | null) =>
      rows
        ? rows.map((r) => ({
            user: String(r.user_name ?? r.User ?? ''),
            host: String(r.host_name ?? r.Host ?? ''),
          }))
        : undefined;

    return evaluateMysqlCatalogPosture(target, {
      requireSecureTransport: tlsRows
        ? readSingleValue(tlsRows, ['Value', 'value'])
        : null,
      anonymousUsers: mapAccounts(anonRows),
      wildcardHostAccounts: mapAccounts(wildRows),
      superPrivAccounts: mapAccounts(superRows),
      queryErrors,
    });
  }

  return buildHonestFallbackPosture(
    target,
    'INTEGRATION_REQUIRED',
    `Configured edge adapter engine '${adapter.engine}' does not match target engine '${target.engine}'.`
  );
}
