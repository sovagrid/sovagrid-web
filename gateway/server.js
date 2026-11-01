/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 Jigokuraku01
 * Additional author attribution terms: see ../ATTRIBUTION.md. */
"use strict";

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import http from "node:http";
import net from "node:net";
import { fileURLToPath } from "node:url";
import ssh2 from "ssh2";

const SOVAGRID_MIN_PYTHON = "3.10";
const SOVAGRID_MIN_SYSTEMD = "247";

const { Client } = ssh2;
const TARGET = "172.30.253.1"; // Fixed Docker bridge gateway: this Linux host only.
const PORT = Number(process.env.SOVAGRID_HOST_SSH_PORT || "22");
const GRANT_COMMAND = "/usr/bin/docker compose --env-file /etc/sovagrid/deploy.env -f /opt/sovagrid-src/sovagrid-blueprint/deploy/compose.yaml run --rm --no-deps -T --entrypoint python3 hub -m sovagrid_hub --db /data/hub.sqlite ssh-grant";
const AMNEZIA_PREVIEW_COMMAND = "/usr/bin/python3 -I /opt/sovagrid-src/sovagrid-vpn/deploy/install-amnezia-control.py preview --target ";
const AMNEZIA_CONTROL_COMMAND = "/usr/bin/python3 -I /opt/sovagrid-src/sovagrid-vpn/deploy/install-amnezia-control.py ";
const AMNEZIA_ADMIN_COMMAND = "/usr/bin/python3 -B -E -S -m sovagrid_vpn.amnezia_admin ";
const AMNEZIA_CONFIRM = Object.freeze({ awg2: "I_HAVE_A_MAINTENANCE_WINDOW_FOR_AMNEZIA_AWG2",
  wireguard: "I_HAVE_A_MAINTENANCE_WINDOW_FOR_AMNEZIA_WIREGUARD" });
// Fixed, read-only inventory. No user input is interpolated into the command or script.
// Keep the classification in step with sovagrid-connect/server_status.py.
const STATUS_COMMAND = "sh -c 'if [ ! -x /usr/bin/python3 ]; then printf \"SG_STATUS_V1:unsupported\\n\"; exit 0; fi; if [ \"$(id -u)\" = 0 ]; then exec /usr/bin/python3 -B -I -; fi; if command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then exec sudo -n /usr/bin/python3 -B -I -; fi; printf \"SG_STATUS_V1:unknown\\n\"'";
const MANAGED_VPN_SOURCE_CHECK = String.raw`
def managed_vpn_source(root=None, owner=0):
    'Recognize only a root-owned, hash-closed Agent VPN extension; never execute it.'
    import hashlib
    import json
    import os
    from pathlib import Path
    import re
    import stat
    import time

    root = Path('/') if root is None else Path(root)
    descriptor = None
    deadline, consumed, visited = time.monotonic() + 5, 0, 0
    sha = re.compile(r'[0-9a-f]{64}\Z')
    part = re.compile(r'[A-Za-z0-9_.-]+\Z')
    stage = re.compile(r'/opt/\.sovagrid-vpn-source-[0-9a-f]{32}\Z')

    def need(value):
        if not value or time.monotonic() > deadline:
            raise ValueError('invalid managed VPN namespace')

    def checked(fd, directory=False, mode=None):
        info = os.fstat(fd)
        need(info.st_uid == owner and not info.st_mode & 0o022 and
             (stat.S_ISDIR(info.st_mode) if directory else
              stat.S_ISREG(info.st_mode) and info.st_nlink == 1))
        need(mode is None or stat.S_IMODE(info.st_mode) == mode)
        return info

    def entries(fd, limit):
        names = []
        with os.scandir(fd) as iterator:
            for entry in iterator:
                need(len(names) < limit)
                names.append(entry.name)
        return names

    def directory(path):
        fd = os.dup(descriptor)
        try:
            for name in Path(path).parts[1:]:
                need(part.fullmatch(name) is not None and name not in ('.', '..'))
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                dir_fd=fd)
                os.close(fd)
                fd = child
                checked(fd, directory=True)
            return fd
        except BaseException:
            os.close(fd)
            raise

    def read(fd, name, limit, *, digest=False, mode=None, attempt=0):
        nonlocal consumed
        child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                        dir_fd=fd)
        try:
            before = checked(child, mode=mode)
            need(before.st_size <= limit)
            data, hashing, size = [], hashlib.sha256(), 0
            while True:
                block = os.read(child, min(65536, limit + 1 - size))
                if not block:
                    break
                size += len(block)
                consumed += len(block)
                need(size <= limit and consumed <= 512 * 1024 * 1024)
                if digest:
                    hashing.update(block)
                else:
                    data.append(block)
            after = os.fstat(child)
            if before.st_nlink == 1 and after.st_nlink == 0:
                # A publisher can atomically replace its old inode while this
                # descriptor is held. Read the new file; never accept old bytes.
                current = os.stat(name, dir_fd=fd, follow_symlinks=False)
                need(attempt < 2 and stat.S_ISREG(current.st_mode) and
                     current.st_uid == owner and current.st_nlink == 1 and not current.st_mode & 0o022 and
                     (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino))
                return read(fd, name, limit, digest=digest, mode=mode, attempt=attempt + 1)
            after = checked(child, mode=mode)
            need((before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                 (after.st_size, after.st_mtime_ns, after.st_ctime_ns) and size == before.st_size)
            return hashing.hexdigest() if digest else b''.join(data)
        finally:
            os.close(child)

    def closed(path, allowed, required=()):
        fd = directory(path)
        try:
            names = set(entries(fd, 16))
            need(set(required) <= names <= set(allowed))
        except BaseException:
            os.close(fd)
            raise
        return fd, names

    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result)
            result[key] = value
        return result

    def document(raw):
        value = json.loads(raw, object_pairs_hook=unique)
        need(json.dumps(value, sort_keys=True, separators=(',', ':'),
                        ensure_ascii=False, allow_nan=False).encode() == raw)
        return value

    def hashes(value):
        need(type(value) is dict and 1 <= len(value) <= 4096)
        for name, digest in value.items():
            need(type(name) is str and len(name) <= 255 and
                 all(piece not in ('', '.', '..') and part.fullmatch(piece)
                     for piece in name.split('/')) and type(digest) is str and sha.fullmatch(digest))

    def receipt(value):
        need(type(value) is dict and set(value) == {'protocol', 'phase', 'source_manifest_sha256',
             'source_files', 'package_files', 'garbage_stage'} and type(value['protocol']) is int and
             value['protocol'] == 1 and value['phase'] == 'active' and
             type(value['source_manifest_sha256']) is str and sha.fullmatch(value['source_manifest_sha256']))
        hashes(value['source_files'])
        hashes(value['package_files'])
        required = {'LICENSE', 'NOTICE', 'ATTRIBUTION.md', 'deploy/install-amnezia-control.py',
            'deploy/install-wireguard-control.py', 'deploy/sovagrid-amnezia-provision',
            'sovagrid_vpn/amnezia_install.py', 'sovagrid_vpn/amnezia_admin.py',
            'sovagrid_vpn/amnezia_provision.py', 'sovagrid_vpn/wireguard_install.py'}
        need(required <= set(value['source_files']))
        need(value['package_files'] == {name.split('/')[1]: digest
            for name, digest in value['source_files'].items()
            if name.startswith('sovagrid_vpn/') and name.endswith('.py') and name.count('/') == 1})
        need(value['garbage_stage'] is None or type(value['garbage_stage']) is str and
             stage.fullmatch(value['garbage_stage']))

    def tree(path, expected):
        directories = {''}
        caches = set()
        for name in expected:
            parents = name.split('/')[:-1]
            directories.update('/'.join(parents[:number]) for number in range(1, len(parents) + 1))
            if name.endswith('.py'):
                caches.add('/'.join(parents + ['__pycache__']))
        found = set()

        def walk(fd, prefix=''):
            nonlocal visited
            for name in entries(fd, 4096):
                visited += 1
                need(visited <= 16384 and part.fullmatch(name) and name not in ('.', '..'))
                relative = prefix + name
                if relative in directories or relative in caches:
                    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                    dir_fd=fd)
                    try:
                        checked(child, directory=True)
                        walk(child, relative + '/')
                    finally:
                        os.close(child)
                elif relative in expected:
                    need(read(fd, name, 32 * 1024 * 1024, digest=True) == expected[relative])
                    found.add(relative)
                else:
                    match = re.fullmatch(r'(.*?)(?:__pycache__/)([A-Za-z0-9_.-]+)\.cpython-[0-9]+\.pyc', relative)
                    need(match is not None and match[1] + match[2] + '.py' in expected)
                    read(fd, name, 32 * 1024 * 1024, digest=True)
        fd = directory(path)
        try:
            walk(fd)
            need(found == set(expected))
        finally:
            os.close(fd)

    opened = []
    try:
        descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        checked(descriptor, directory=True)
        for path, allowed, required in (
            ('/opt/sovagrid-src', {'sovagrid-vpn'}, {'sovagrid-vpn'}),
            ('/opt/sovagrid-vpn', {'sovagrid_vpn'}, {'sovagrid_vpn'}),
            ('/var/lib/sovagrid', {'vpn-source', 'vpn'}, {'vpn-source'})):
            fd, _names = closed(path, allowed, required)
            opened.append(fd)
        fd, names = closed('/var/lib/sovagrid/vpn-source', {'state.json', '.lock'}, {'state.json'})
        opened.append(fd)
        checked(fd, directory=True, mode=0o700)
        raw = read(fd, 'state.json', 512 * 1024, mode=0o600)
        state = document(raw)
        receipt(state)
        if '.lock' in names:
            need(read(fd, '.lock', 0, mode=0o600) == b'')
        tree('/opt/sovagrid-src/sovagrid-vpn', state['source_files'])
        tree('/opt/sovagrid-vpn/sovagrid_vpn', state['package_files'])
        if state['garbage_stage'] is not None:
            try:
                garbage = directory(state['garbage_stage'])
            except FileNotFoundError:
                pass
            else:
                try:
                    checked(garbage, directory=True, mode=0o700)
                finally:
                    os.close(garbage)
        if 'vpn' in set(entries(opened[2], 16)):
            vpn = directory('/var/lib/sovagrid/vpn')
            opened.append(vpn)
            for name in entries(vpn, 32):
                need(name == 'status.json' or re.fullmatch(r'\.vpn-status-[A-Za-z0-9_]{8}', name))
                if name != 'status.json':
                    try:
                        temporary = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                                            dir_fd=vpn)
                    except FileNotFoundError:
                        continue  # This known publisher scratch file was renamed.
                    try:
                        need(checked(temporary).st_size <= 65536)
                    finally:
                        os.close(temporary)
                    continue  # A scratch file may still contain incomplete JSON.
                value = json.loads(read(vpn, name, 65536), object_pairs_hook=unique)
                need(type(value) is dict and type(value.get('schema_version')) is int and value['schema_version'] == 1 and
                     type(value.get('collected_at')) is int and value['collected_at'] > 0)
        need(read(fd, 'state.json', 512 * 1024, mode=0o600) == raw)
        need(set(entries(opened[0], 16)) == {'sovagrid-vpn'} and
             set(entries(opened[1], 16)) == {'sovagrid_vpn'} and
             {'vpn-source'} <= set(entries(opened[2], 16)) <= {'vpn-source', 'vpn'} and
             set(entries(fd, 16)) == names)
        return True
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, RecursionError, AttributeError):
        return False
    finally:
        for fd in opened:
            os.close(fd)
        if descriptor is not None:
            os.close(descriptor)
`;
const STATUS_SCRIPT = String.raw`# SOVAGRID_SSH_STATUS_V1
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import re
${MANAGED_VPN_SOURCE_CHECK}
SOVAGRID_MIN_PYTHON = '${SOVAGRID_MIN_PYTHON}'
SOVAGRID_MIN_SYSTEMD = '${SOVAGRID_MIN_SYSTEMD}'

def node(path):
    try:
        return Path(path).lstat()
    except FileNotFoundError:
        return None

def present(path):
    return node(path) is not None

def regular(path):
    info = node(path)
    return info is not None and stat.S_ISREG(info.st_mode) and info.st_uid == 0

def directory(path):
    info = node(path)
    return info is not None and stat.S_ISDIR(info.st_mode) and info.st_uid == 0

def result(kind):
    print('SG_STATUS_V1:' + kind, flush=True)
    raise SystemExit(0)

try:
    if os.geteuid() != 0:
        result('unknown')
    if (sys.platform != 'linux' or sys.version_info[:2] < tuple(map(int, SOVAGRID_MIN_PYTHON.split('.'))) or
            not Path('/run/systemd/system').is_dir()):
        result('unsupported')
    version = subprocess.run(['systemctl', 'show', '--property=Version', '--value'], capture_output=True, text=True, timeout=5, check=False)
    match = re.match(r'\A([0-9]{1,4})(?:[^0-9]|$)', version.stdout)
    if version.returncode or not match or int(match[1]) < int(SOVAGRID_MIN_SYSTEMD):
        result('unsupported')
    manager = subprocess.run(['systemctl', 'is-system-running'], capture_output=True, text=True, timeout=5, check=False)
    if manager.stdout.strip() not in ('running', 'degraded'):
        result('unsupported')
    full = directory('/opt/sovagrid-src') and regular('/opt/sovagrid-src/sovagrid-bundle.json') and \
        regular('/var/lib/sovagrid/.managed-by-run-sh')
    if full:
        result('managed')
    agent = regular('/opt/sovagrid-agent-installer/source-manifest.json') and \
        regular('/etc/systemd/system/sovagrid-agent.service') and \
        directory('/var/lib/sovagrid-agent-enrollment')
    if agent and not any(present(path) for path in (
        '/etc/sovagrid-hub', '/etc/sovagrid/.agent-unit-managed-by-run-sh',
    )):
        vpn = any(present(path) for path in ('/opt/sovagrid-src', '/opt/sovagrid-vpn', '/var/lib/sovagrid'))
        if not vpn or managed_vpn_source():
            result('agent_only')
    reserved = (
        '/opt/sovagrid-src', '/opt/sovagrid-agent', '/opt/sovagrid-agent-installer',
        '/opt/sovagrid-vpn', '/etc/sovagrid', '/etc/sovagrid-hub',
        '/etc/sovagrid-agent-tunnel', '/etc/sovagrid-agent-tunnel-public',
        '/var/lib/sovagrid', '/var/lib/sovagrid-agent',
        '/var/lib/sovagrid-agent-enrollment', '/var/lib/sovagrid-hub-tunnels',
        '/var/lib/sovagrid-first-install',
    )
    if any(present(path) for path in reserved):
        result('conflict')
    for base in ('/etc/systemd/system', '/run/systemd/system', '/usr/local/lib/systemd/system'):
        path = Path(base)
        if path.is_dir() and any(entry.name.startswith('sovagrid-') for entry in path.iterdir()):
            result('conflict')
    if shutil.which('docker'):
        scan = subprocess.run(
            ['docker', 'ps', '-a', '--filter', 'label=com.docker.compose.project=sovagrid',
             '--format', '{{.ID}}'], capture_output=True, timeout=8, check=False,
        )
        if scan.returncode != 0:
            result('unknown')
        if scan.stdout.strip():
            result('conflict')
    result('missing')
except (OSError, UnicodeError, ValueError, subprocess.TimeoutExpired):
    result('unknown')
`;
// A read-only route probe runs on the entered Linux server. The destination is
// JSON on stdin; it is never interpolated into a remote command or Python code.
const HUB_ROUTE_COMMAND = String.raw`python3 -I -c 'import json, socket, sys
try:
    endpoint = json.load(sys.stdin)
    if (type(endpoint) is not dict or set(endpoint) != {"host", "port"} or
            type(endpoint["host"]) is not str or type(endpoint["port"]) is not int):
        raise ValueError("bad endpoint")
    with socket.create_connection((endpoint["host"], endpoint["port"]), timeout=4):
        print("SG_HUB_ROUTE_V1:reachable")
except (OSError, ValueError, TypeError):
    print("SG_HUB_ROUTE_V1:unreachable")
'`;
const HUB_ACCESS_URL = "http://hub:8765/api/v1/session/access";
const AGENT_SOCKET = "/run/sovagrid-web-agent/control.sock";
const MAX_BODY = 70 * 1024;
const MAX_JUMP_BODY = 160 * 1024;
const MAX_AGENT_REPLY = 32 * 1024;
const RESTORE_CHUNK = 4 * 1024 * 1024;
const RESTORE_ID = /^[0-9a-f]{32}$/;
const RESTORE_ACTIONS = new Set(["import-init", "import-status", "import-chunk", "import-delete",
  "prepare", "status", "list", "inspect", "preview", "start", "recover", "retry"]);
const RESTORE_LIMITS = Object.freeze({ host_manifest: 65536, host: 8 * 1024 ** 3,
  images_manifest: 4096, images: 8 * 1024 ** 3, receipt: 8192 });
const RESTORE_ERRORS = new Set(["INVALID_INPUT", "INVALID_OPERATION", "INVALID_OFFSET", "UNSAFE_STATE",
  "INSUFFICIENT_SPACE", "ARCHIVE_FULL", "BUSY", "SOURCE_CHANGED", "SOURCE_UNAVAILABLE", "SOURCE_INCOMPLETE",
  "SOURCE_UNSUPPORTED", "SOURCE_UNTRUSTED", "TARGET_CHANGED", "TARGET_UNAVAILABLE", "STALE_REVISION",
  "RESUME_REQUIRED", "RESPONSE_TOO_LARGE", "RESTORE_PREPARE_FAILED", "RESTORE_RESPONSE_UNCERTAIN",
  "AUTH_REQUIRED", "ADMIN_FORBIDDEN", "HUB_UNAVAILABLE", "RUNTIME_UNAVAILABLE"]);
const MAX_OUTPUT = 4096;
const MAX_STATUS_OUTPUT = 512;
// The installer can list 128 owned clients, each with a 32-character name.
const MAX_AMNEZIA_PREVIEW_OUTPUT = 16 * 1024;
const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;
const HEX_SHA = /^[0-9a-f]{64}$/;
const IMAGE_SHA = /^sha256:[0-9a-f]{64}$/;
const USERNAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/;
const GRANT = /^[A-Za-z0-9_-]{43}$/;
const BEARER = /^Bearer ([A-Za-z0-9_-]{43})$/;
const DIRECT_SESSION_ID = /^[A-Za-z0-9_-]{43}$/;
const DIRECT_OPEN_FIELDS = ["host", "port", "username", "method", "fingerprint", "password",
  "private_key", "passphrase"];
const DIRECT_MAX_INPUT = 4096;
const DIRECT_MAX_OUTPUT = 256 * 1024;
const DIRECT_RESPONSE_OUTPUT = 64 * 1024;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const AGENT_ACTIONS = new Set(["prepare", "apply", "resume", "cleanup", "interrupt", "status", "list",
  "agent-features-preview", "agent-features-apply",
  "vpn-source-preview", "vpn-source-apply", "vpn-source-recover",
  "wg-control-preview", "wg-control-apply", "wg-control-recover",
  "amnezia-provision-preview", "amnezia-provision-apply", "amnezia-provision-recover"]);
const AGENT_ERRORS = new Set(["AUTH_REQUIRED", "ADMIN_FORBIDDEN", "HUB_UNAVAILABLE", "BUSY", "INVALID_INPUT", "INVALID_REQUEST_ID",
  "INVALID_REVISION", "INVALID_FINGERPRINT", "INVALID_TARGET", "HOST_KEY_MISMATCH",
  "HOST_KEY_CHANGED", "NOT_FOUND",
  "STALE_REVISION", "RESUME_REQUIRED", "RECOVERY_REQUIRED", "ALREADY_ACTIVE", "TARGET_CHANGED",
  "PREPARE_UNCERTAIN", "APPLY_UNCERTAIN", "RESUME_UNCERTAIN", "CLEANUP_UNCERTAIN",
  "ARCHIVE_UNSAFE", "ARCHIVE_FULL",
  "SSH_UNAVAILABLE", "SOURCE_UNTRUSTED", "RUNTIME_UNAVAILABLE", "INVALID_JOURNAL",
  "INSTALLER_UNAVAILABLE", "ROOT_REQUIRED", "JOURNAL_UNAVAILABLE", "UNSAFE_LOCK",
  "INVALID_REQUEST", "SOURCE_CHANGED", "STATE_CONFLICT", "OWNERSHIP_CONFLICT",
  "STALE_PREVIEW", "CONTROL_ACTIVE", "OPERATION_FAILED", "INTERNAL_ERROR", "INSUFFICIENT_SPACE", "RESTORE_RECOVERY",
  "STAGE_CLEANUP_REQUIRED", "RESPONSE_TOO_LARGE", "SOURCE_NOT_PREPARED",
  "AGENT_UNAVAILABLE", "DEPENDENCIES_UNAVAILABLE", "RECOVERY_UNCERTAIN",
  "UNSUPPORTED_PLATFORM", "UNSUPPORTED_DEPENDENCIES", "ALREADY_INSTALLED", "CONTAINER_EXISTS", "TUN_UNAVAILABLE",
  "UNSAFE_STATE", "DOCKER_UNAVAILABLE", "DOCKER_OPERATION_FAILED", "DOCKER_RESPONSE_TOO_LARGE",
  "IMAGE_IDENTITY_INVALID", "CONTAINER_IDENTITY_INVALID", "INVALID_PORT", "INVALID_SUBNET",
  "INVALID_ROUTE", "PREVIEW_STALE", "AWG_RUNTIME_UNVERIFIED", "MANUAL_RECOVERY_REQUIRED",
  "CONFIRMATION_REQUIRED", "AMNEZIA_PROVISION_FAILED", "UDP_PORT_BUSY", "SOURCE_BUSY",
  "INSTALLATION_DRIFT", "AGENT_NOT_ENROLLED", "AGENT_UPDATE_REQUIRED", "FEATURES_UNAVAILABLE",
  "SERVICE_FAILED", "METRIC_UNCONFIRMED"]);
const WG_DEPENDENCIES = new Set(["wg", "wg-quick", "ip", "python3-cryptography", "apparmor_parser"]);
const WG_REASONS = new Set(["SOURCE_NOT_PREPARED", "SOURCE_CHANGED", "AGENT_UNAVAILABLE",
  "DEPENDENCIES_UNAVAILABLE", "RECOVERY_REQUIRED", "CONTROL_ACTIVE", "BUSY",
  "OPERATION_FAILED", "ROOT_REQUIRED", "SSH_UNAVAILABLE", "STALE_PREVIEW"]);
const PROVISION_FULL_REASONS = new Set(["UNSUPPORTED_PLATFORM", "RECOVERY_REQUIRED",
  "ALREADY_INSTALLED", "CONTAINER_EXISTS", "TUN_UNAVAILABLE", "UDP_PORT_BUSY",
  "INSTALLATION_DRIFT"]);
const PROVISION_REASONS = new Set([...PROVISION_FULL_REASONS, "ROOT_REQUIRED", "UNSAFE_STATE",
  "DOCKER_UNAVAILABLE", "DOCKER_OPERATION_FAILED", "IMAGE_IDENTITY_INVALID",
  "CONTAINER_IDENTITY_INVALID", "DOCKER_RESPONSE_TOO_LARGE", "INVALID_PORT", "INVALID_SUBNET",
  "INVALID_ROUTE", "SOURCE_NOT_PREPARED", "SOURCE_UNTRUSTED", "SOURCE_BUSY"]);

function canonicalPrivate24(value) {
  if (typeof value !== "string" || value.length > 18) return false;
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.0\/24$/.exec(value);
  if (!match || match.slice(1).some((octet) => String(Number(octet)) !== octet || Number(octet) > 255)) {
    return false;
  }
  const [first, second] = match.slice(1).map(Number);
  return first === 10 || first === 172 && second >= 16 && second <= 31 ||
    first === 192 && second === 168;
}

if (!Number.isSafeInteger(PORT) || PORT < 1 || PORT > 65535) {
  throw new Error("Invalid fixed host SSH port");
}

export function hostKey(key) {
  if (!Buffer.isBuffer(key) || key.length < 8 || key.length > 8192) {
    throw new Error("Invalid SSH host key");
  }
  const length = key.readUInt32BE(0);
  if (length < 4 || length > 96 || 4 + length > key.length) {
    throw new Error("Invalid SSH host key type");
  }
  const type = key.subarray(4, 4 + length).toString("ascii");
  if (!/^[A-Za-z0-9@._-]+$/.test(type)) throw new Error("Invalid SSH host key type");
  return { key_type: type, fingerprint: "SHA256:" + createHash("sha256").update(key).digest("base64").replace(/=+$/, "") };
}

function sameFingerprint(actual, expected) {
  if (!FINGERPRINT.test(expected)) return false;
  return timingSafeEqual(Buffer.from(actual), Buffer.from(expected));
}

function pinnedHostKeyBlob(blob, fingerprint) {
  if (typeof blob !== "string" || blob.length < 12 || blob.length > 10924 ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(blob)) throw new Error("INVALID_INPUT");
  const key = Buffer.from(blob, "base64");
  if (key.toString("base64") !== blob) throw new Error("INVALID_INPUT");
  let actual;
  try { actual = hostKey(key).fingerprint; }
  catch { throw new Error("INVALID_INPUT"); }
  if (!sameFingerprint(actual, fingerprint)) throw new Error("HOST_KEY_CHANGED");
  return blob;
}

export function validateLogin(value) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      !["username", "method", "fingerprint", "password", "private_key", "passphrase"].every((key) =>
        Object.hasOwn(value, key)) || Object.keys(value).length !== 6 ||
      typeof value.username !== "string" || !USERNAME.test(value.username) ||
      typeof value.fingerprint !== "string" || !FINGERPRINT.test(value.fingerprint) ||
      !["password", "private_key"].includes(value.method) ||
      typeof value.password !== "string" || typeof value.private_key !== "string" ||
      typeof value.passphrase !== "string") {
    throw new Error("INVALID_INPUT");
  }
  if (value.method === "password") {
    if (!value.password || value.password.length > 1024 || value.private_key || value.passphrase) {
      throw new Error("INVALID_INPUT");
    }
  } else if (!value.private_key || Buffer.byteLength(value.private_key, "utf8") > 65536 ||
             value.password || value.passphrase.length > 1024) {
    throw new Error("INVALID_INPUT");
  }
  return value;
}

export function validateAmneziaPreview(value) {
  const fields = amneziaConnectionFields(value);
  const remote = value && typeof value === "object" && !Array.isArray(value) &&
    (Object.hasOwn(value, "host") || Object.hasOwn(value, "port"));
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      !exactFields(value, fields) ||
      !["awg2", "wireguard"].includes(value.target)) {
    throw new Error("INVALID_INPUT");
  }
  const login = Object.fromEntries(["username", "method", "fingerprint", "password", "private_key", "passphrase"]
    .map((key) => [key, value[key]]));
  validateLogin(login);
  const route = Object.hasOwn(value, "jump") ? validateVpnActionRoute(value, ["target"]) : null;
  return { login, target: value.target,
    ...(remote ? { endpoint: validateTargetHostKey({ host: value.host, port: value.port }) } : {}),
    ...(route ? { jump: route.jump, host_key_blob: route.host_key_blob } : {}) };
}

function amneziaConnectionFields(value) {
  return ["username", "method", "fingerprint", "password", "private_key", "passphrase", "target",
    ...(Object.hasOwn(value ?? {}, "host") || Object.hasOwn(value ?? {}, "port") ? ["host", "port"] : []),
    ...(Object.hasOwn(value ?? {}, "jump") ? ["host_key_blob", "jump"] : [])];
}

function canonicalSubnet(value) {
  if (typeof value !== "string" || value.length > 32) return false;
  const match = /^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\/(\d|[12]\d|3[0-2])$/.exec(value);
  if (!match || net.isIP(match[1]) !== 4 || match[1].split(".").some((part) =>
    String(Number(part)) !== part)) return false;
  const prefix = Number(match[2]);
  const address = match[1].split(".").reduce((number, octet) => (number * 256 + Number(octet)) >>> 0, 0);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (address & mask) >>> 0 === address;
}

const ENROLL_PREVIEW_FIELDS = ["protocol", "action", "writes", "target", "container_id",
  "image_id", "config_sha256", "table_sha256", "configured_clients", "vpn_protocol",
  "interface", "listen_port", "server_subnet", "host_key_fingerprint", "reverify_required"];
const REMOTE_REVIEW_FIELDS = ["scope", "host", "port"];
const JUMP_REVIEW_FIELDS = ["jump_host", "jump_port", "jump_host_key_fingerprint"];

function amneziaReviewRouteFields(selected) {
  return [...(selected.endpoint ? REMOTE_REVIEW_FIELDS : []),
    ...(selected.jump ? JUMP_REVIEW_FIELDS : [])];
}

function amneziaIdentity(value, selected) {
  if (!selected.endpoint) return value;
  return { ...value, scope: "entered_target", host: selected.endpoint.host,
    port: selected.endpoint.port, host_key_fingerprint: selected.login.fingerprint,
    ...(selected.jump ? { jump_host: selected.jump.host, jump_port: selected.jump.port,
      jump_host_key_fingerprint: selected.jump.fingerprint } : {}) };
}

function exactAmneziaIdentity(reviewed, selected) {
  return !selected.endpoint || (reviewed.scope === "entered_target" &&
    reviewed.host === selected.endpoint.host && reviewed.port === selected.endpoint.port &&
    reviewed.host_key_fingerprint === selected.login.fingerprint &&
    (selected.jump ? reviewed.jump_host === selected.jump.host &&
      reviewed.jump_port === selected.jump.port &&
      reviewed.jump_host_key_fingerprint === selected.jump.fingerprint :
      JUMP_REVIEW_FIELDS.every((key) => !Object.hasOwn(reviewed, key))));
}

export function safeAmneziaEnrollmentPreview(raw, target, fingerprint, endpoint = null) {
  let value;
  try { value = JSON.parse(raw); } catch { throw new Error("SETUP_UNAVAILABLE"); }
  const identity = target === "awg2" ? ["amneziawg", "awg0"] : ["wireguard", "wg0"];
  const fields = ["target", "container_id", "image_id", "config_sha256", "table_sha256",
    "configured_clients", "protocol", "interface", "listen_port", "server_subnet"];
  if (!exactFields(value, fields) || value.target !== target || !HEX_SHA.test(value.container_id) ||
      !IMAGE_SHA.test(value.image_id) || !HEX_SHA.test(value.config_sha256) ||
      !HEX_SHA.test(value.table_sha256) || !Number.isSafeInteger(value.configured_clients) ||
      value.configured_clients < 0 || value.configured_clients > 4096 ||
      value.protocol !== identity[0] || value.interface !== identity[1] ||
      !Number.isSafeInteger(value.listen_port) || value.listen_port < 1 ||
      value.listen_port > 65535 || !canonicalSubnet(value.server_subnet) ||
      !FINGERPRINT.test(fingerprint)) throw new Error("SETUP_UNAVAILABLE");
  return { protocol: 1, action: "enroll_preview", writes: false, target,
    container_id: value.container_id, image_id: value.image_id,
    config_sha256: value.config_sha256, table_sha256: value.table_sha256,
    configured_clients: value.configured_clients, vpn_protocol: value.protocol,
    interface: value.interface, listen_port: value.listen_port,
    server_subnet: value.server_subnet, host_key_fingerprint: fingerprint,
    reverify_required: true,
    ...(endpoint ? { scope: "entered_target", host: endpoint.host, port: endpoint.port } : {}) };
}

function validateEnrollmentReview(value, selected) {
  const { target, login, endpoint } = selected;
  if (!exactFields(value, [...ENROLL_PREVIEW_FIELDS, ...amneziaReviewRouteFields(selected)]) || value.protocol !== 1 ||
      value.action !== "enroll_preview" || value.writes !== false ||
      value.reverify_required !== true || value.target !== target ||
      value.host_key_fingerprint !== login.fingerprint || !exactAmneziaIdentity(value, selected) ||
      !HEX_SHA.test(value.container_id) ||
      !IMAGE_SHA.test(value.image_id) || !HEX_SHA.test(value.config_sha256) ||
      !HEX_SHA.test(value.table_sha256) || !Number.isSafeInteger(value.configured_clients) ||
      value.configured_clients < 0 || value.configured_clients > 4096 ||
      value.vpn_protocol !== (target === "awg2" ? "amneziawg" : "wireguard") ||
      value.interface !== (target === "awg2" ? "awg0" : "wg0") ||
      !Number.isSafeInteger(value.listen_port) || value.listen_port < 1 ||
      value.listen_port > 65535 || !canonicalSubnet(value.server_subnet)) {
    throw new Error("INVALID_INPUT");
  }
  return value;
}

export function validateAmneziaEnrollment(value) {
  const connectionFields = amneziaConnectionFields(value);
  if (!exactFields(value, [...connectionFields, "reviewed", "confirm"]) ||
      value.confirm !== "ENROLL_EXISTING_CONTAINER") {
    throw new Error("INVALID_INPUT");
  }
  const selected = validateAmneziaPreview(Object.fromEntries(connectionFields
    .map((key) => [key, value[key]])));
  return { ...selected, reviewed: validateEnrollmentReview(value.reviewed, selected) };
}

export function validateTargetHostKey(value) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).length !== (Object.hasOwn(value, "jump") ? 3 : 2) ||
      !Object.hasOwn(value, "host") ||
      !Object.hasOwn(value, "port") || typeof value.host !== "string" ||
      !Number.isSafeInteger(value.port) || value.port < 1 || value.port > 65535) {
    throw new Error("INVALID_INPUT");
  }
  const host = value.host;
  if (!host || host.length > 253 || host !== host.trim() || host.includes("%") ||
      host.includes("[") || host.includes("]")) {
    throw new Error("INVALID_INPUT");
  }
  if (net.isIP(host) === 0) {
    // A hostname is an ASCII DNS name or a single-label local name. A
    // numeric-only string is ambiguous in resolver APIs and must be an IP.
    const labels = host.split(".");
    if (/^[0-9.]+$/.test(host) || labels.some((label) => label.length < 1 ||
        label.length > 63 || !/^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label))) {
      throw new Error("INVALID_INPUT");
    }
  }
  const canonicalHost = net.isIP(host) === 6 ?
    new URL(`http://[${host}]/`).hostname.slice(1, -1) : host.toLowerCase();
  return { host: canonicalHost, port: value.port,
    ...(Object.hasOwn(value, "jump") ? { jump: validateTargetStatus(value.jump) } : {}) };
}

export function validateTargetStatus(value) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).length !== 8 ||
      !["host", "port", "username", "method", "fingerprint", "password", "private_key", "passphrase"]
        .every((key) => Object.hasOwn(value, key))) {
    throw new Error("INVALID_INPUT");
  }
  const target = validateTargetHostKey({ host: value.host, port: value.port });
  if (typeof value.method === "string" && !["password", "private_key"].includes(value.method)) {
    throw new Error("UNSUPPORTED_AUTH_METHOD");
  }
  const login = Object.fromEntries(["username", "method", "fingerprint", "password", "private_key", "passphrase"]
    .map((key) => [key, value[key]]));
  validateLogin(login);
  return { ...target, ...login };
}

function validateTargetRouteStatus(value) {
  const fields = ["host", "port", "username", "method", "fingerprint", "password",
    "private_key", "passphrase"];
  if (!exactFields(value, Object.hasOwn(value ?? {}, "jump") ? [...fields, "jump"] : fields)) {
    throw new Error("INVALID_INPUT");
  }
  const target = validateTargetStatus(Object.fromEntries(fields.map((key) => [key, value[key]])));
  return { target, jump: Object.hasOwn(value, "jump") ? validateTargetStatus(value.jump) : null };
}

export function validateTargetInstallPreview(value) {
  const fields = ["host", "port", "username", "method", "fingerprint", "password",
    "private_key", "passphrase", "name", "hub_host", "hub_port", "local_port"];
  const withJump = Object.hasOwn(value ?? {}, "jump");
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).length !== fields.length + Number(withJump) ||
      fields.some((key) => !Object.hasOwn(value, key))) {
    throw new Error("INVALID_INPUT");
  }
  const target = validateTargetStatus(Object.fromEntries(fields.slice(0, 8).map((key) => [key, value[key]])));
  const jump = withJump ? validateTargetStatus(value.jump) : null;
  if (typeof value.name !== "string" || value.name.length < 1 || value.name.length > 80 ||
      value.name !== value.name.trim() || value.name.includes("PRIVATE KEY") ||
      [...value.name].some((char) => char !== " " && /[\p{C}\p{Z}]/u.test(char))) {
    throw new Error("INVALID_INPUT");
  }
  const hubHost = value.hub_host;
  const version = typeof hubHost === "string" ? net.isIP(hubHost) : 0;
  if (!version || hubHost !== hubHost.trim() || hubHost.includes("%") || hubHost.length > 45 ||
      !Number.isSafeInteger(value.hub_port) || value.hub_port < 1 || value.hub_port > 65535 ||
      !Number.isSafeInteger(value.local_port) || value.local_port < 1024 || value.local_port > 65535) {
    throw new Error("INVALID_INPUT");
  }
  let normalizedHubHost = hubHost;
  if (version === 4) {
    const first = Number(hubHost.split(".")[0]);
    if (first === 0 || first === 127 || first >= 224) throw new Error("INVALID_INPUT");
  } else {
    try { normalizedHubHost = new URL("http://[" + hubHost + "]/").hostname.slice(1, -1); }
    catch { throw new Error("INVALID_INPUT"); }
    if (normalizedHubHost === "::" || normalizedHubHost === "::1" ||
        /^ff[0-9a-f]{2}(?=:|$)/.test(normalizedHubHost) ||
        normalizedHubHost.startsWith("::ffff:")) throw new Error("INVALID_INPUT");
  }
  return { ...target, ...(jump ? { jump } : {}), name: value.name,
    hub_endpoint: { host: normalizedHubHost, port: value.hub_port, local_port: value.local_port } };
}

function exactFields(value, fields) {
  return value && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === fields.length && fields.every((key) => Object.hasOwn(value, key));
}

const VPN_CREDENTIAL_FIELDS = ["host", "port", "username", "method", "fingerprint",
  "password", "private_key", "passphrase"];
function validateVpnActionRoute(value, extraFields) {
  const withJump = Object.hasOwn(value ?? {}, "jump");
  if (!exactFields(value, [...VPN_CREDENTIAL_FIELDS, ...extraFields,
        ...(withJump ? ["host_key_blob", "jump"] : [])])) throw new Error("INVALID_INPUT");
  const target = validateTargetStatus(Object.fromEntries(VPN_CREDENTIAL_FIELDS.map((key) =>
    [key, value[key]])));
  if (!withJump) return target;
  if (!exactFields(value.jump, [...VPN_CREDENTIAL_FIELDS, "host_key_blob"])) {
    throw new Error("INVALID_INPUT");
  }
  const jump = validateTargetStatus(Object.fromEntries(VPN_CREDENTIAL_FIELDS.map((key) =>
    [key, value.jump[key]])));
  pinnedHostKeyBlob(value.host_key_blob, target.fingerprint);
  pinnedHostKeyBlob(value.jump.host_key_blob, jump.fingerprint);
  return { ...target, host_key_blob: value.host_key_blob,
    jump: { ...jump, host_key_blob: value.jump.host_key_blob } };
}

export function validateAgentPayload(action, value) {
  if (!AGENT_ACTIONS.has(action)) throw new Error("INVALID_INPUT");
  if (action.startsWith("agent-features-")) {
    const apply = action === "agent-features-apply";
    const target = validateVpnActionRoute(value, ["server_id", "features",
      ...(apply ? ["expected_review_sha256", "confirm"] : [])]);
    if (typeof value.server_id !== "string" || !UUID.test(value.server_id) ||
        !(value.features === null && !apply || validAgentFeatures(value.features)) ||
        apply && (value.confirm !== true || typeof value.expected_review_sha256 !== "string" ||
          !HEX_SHA.test(value.expected_review_sha256))) throw new Error("INVALID_INPUT");
    return { ...target, server_id: value.server_id, features: value.features === null ? null : { ...value.features },
      ...(apply ? { expected_review_sha256: value.expected_review_sha256, confirm: true } : {}) };
  }
  if (action.startsWith("amnezia-provision-")) {
    const configFields = ["listen_port", "subnet", "route_mode"];
    const fields = action === "amnezia-provision-apply" ?
      [...configFields, "expected_state", "confirm"] :
      action === "amnezia-provision-recover" ? ["confirm"] : configFields;
    const target = validateVpnActionRoute(value, fields);
    if (action === "amnezia-provision-recover") {
      if (value.confirm !== true) throw new Error("INVALID_INPUT");
      return { ...target, confirm: true };
    }
    if (!Number.isSafeInteger(value.listen_port) || value.listen_port < 1 || value.listen_port > 65535 ||
        !canonicalPrivate24(value.subnet) || !["full", "split"].includes(value.route_mode)) {
      throw new Error("INVALID_INPUT");
    }
    const configured = { ...target, listen_port: value.listen_port,
      subnet: value.subnet, route_mode: value.route_mode };
    if (action === "amnezia-provision-preview") return configured;
    if (typeof value.expected_state !== "string" || !HEX_SHA.test(value.expected_state) ||
        value.confirm !== true) throw new Error("INVALID_INPUT");
    return { ...configured, expected_state: value.expected_state, confirm: true };
  }
  if (action.startsWith("wg-control-")) {
    const fields = action === "wg-control-apply" ? ["expected", "confirm"] :
      action === "wg-control-recover" ? ["confirm"] : [];
    const target = validateVpnActionRoute(value, fields);
    if (action === "wg-control-preview") return target;
    if (value.confirm !== true) throw new Error("INVALID_INPUT");
    if (action === "wg-control-recover") return { ...target, confirm: true };
    if (!exactFields(value.expected, ["state_revision", "source_revision"]) ||
        !["state_revision", "source_revision"].every((key) =>
          typeof value.expected[key] === "string" && HEX_SHA.test(value.expected[key]))) {
      throw new Error("INVALID_INPUT");
    }
    return { ...target, expected: { state_revision: value.expected.state_revision,
      source_revision: value.expected.source_revision }, confirm: true };
  }
  if (action.startsWith("vpn-source-")) {
    const maintenance = Object.hasOwn(value ?? {}, "maintenance");
    const fields = action === "vpn-source-apply" ? ["expected", ...(maintenance ? ["maintenance"] : [])] : [];
    if (maintenance && value.maintenance !== true) throw new Error("INVALID_INPUT");
    const target = validateVpnActionRoute(value, fields);
    if (action !== "vpn-source-apply") return target;
    const expectedFields = ["source_manifest_sha256", "installed_sha256", "state_sha256", "candidate_sha256"];
    if (!exactFields(value.expected, expectedFields) ||
        expectedFields.some((key) => typeof value.expected[key] !== "string" || !HEX_SHA.test(value.expected[key]))) {
      throw new Error("INVALID_INPUT");
    }
    return { ...target, expected: Object.fromEntries(expectedFields.map((key) => [key, value.expected[key]])),
      ...(maintenance ? { maintenance: true } : {}) };
  }
  if (action === "prepare") {
    const withJump = Object.hasOwn(value ?? {}, "jump");
    const preview = withJump ? Object.fromEntries(Object.entries(value)
      .filter(([key]) => key !== "host_key_blob" && key !== "jump")) : value;
    if (withJump) preview.jump = Object.fromEntries(Object.entries(value.jump ?? {})
      .filter(([key]) => key !== "host_key_blob"));
    const selected = validateTargetInstallPreview(preview);
    if (withJump && (!exactFields(value.jump, ["host", "port", "username", "method",
          "fingerprint", "password", "private_key", "passphrase", "host_key_blob"]) ||
        Object.keys(value).length !== 14 || !Object.hasOwn(value, "host_key_blob"))) {
      throw new Error("INVALID_INPUT");
    }
    if (withJump) {
      pinnedHostKeyBlob(value.host_key_blob, selected.fingerprint);
      pinnedHostKeyBlob(value.jump.host_key_blob, selected.jump.fingerprint);
    }
    return { host: selected.host, port: selected.port, username: selected.username,
      method: selected.method, fingerprint: selected.fingerprint,
      password: selected.password, private_key: selected.private_key, passphrase: selected.passphrase,
      name: selected.name, hub_host: selected.hub_endpoint.host,
      hub_port: selected.hub_endpoint.port, local_port: selected.hub_endpoint.local_port,
      ...(withJump ? { host_key_blob: value.host_key_blob,
        jump: { ...selected.jump, host_key_blob: value.jump.host_key_blob } } : {}) };
  }
  if (action === "resume") {
    const fields = ["request_id", "host", "port", "username", "method", "fingerprint",
      "password", "private_key", "passphrase"];
    const withJump = Object.hasOwn(value ?? {}, "jump");
    if (!exactFields(value, withJump ? [...fields, "host_key_blob", "jump"] : fields) ||
        typeof value.request_id !== "string" ||
        !UUID.test(value.request_id)) throw new Error("INVALID_INPUT");
    const target = validateTargetStatus(Object.fromEntries(fields.slice(1).map((key) => [key, value[key]])));
    if (!withJump) return { request_id: value.request_id, ...target };
    if (!exactFields(value.jump, ["host", "port", "username", "method", "fingerprint",
      "password", "private_key", "passphrase", "host_key_blob"])) throw new Error("INVALID_INPUT");
    const jump = validateTargetStatus(Object.fromEntries(fields.slice(1).map((key) =>
      [key, value.jump[key]])));
    pinnedHostKeyBlob(value.host_key_blob, target.fingerprint);
    pinnedHostKeyBlob(value.jump.host_key_blob, jump.fingerprint);
    return { request_id: value.request_id, ...target, host_key_blob: value.host_key_blob,
      jump: { ...jump, host_key_blob: value.jump.host_key_blob } };
  }
  if (action === "apply" || action === "cleanup") {
    if (!exactFields(value, ["request_id", "expected_revision"]) ||
        typeof value.request_id !== "string" || !UUID.test(value.request_id) ||
        !Number.isSafeInteger(value.expected_revision) || value.expected_revision < 1) {
      throw new Error("INVALID_INPUT");
    }
    return { request_id: value.request_id, expected_revision: value.expected_revision };
  }
  if (action === "status" || action === "interrupt") {
    if (action === "interrupt" && exactFields(value, [])) return {};
    if (!exactFields(value, ["request_id"]) ||
        typeof value.request_id !== "string" || !UUID.test(value.request_id)) {
      throw new Error("INVALID_INPUT");
    }
    return { request_id: value.request_id };
  }
  if (!exactFields(value, [])) throw new Error("INVALID_INPUT");
  return {};
}

function safeAgentRecord(value) {
  const phases = ["prepared", "transport_ready", "registered", "active"];
  if (!value || typeof value !== "object" || Array.isArray(value) || value.protocol !== 1 ||
      typeof value.request_id !== "string" || !UUID.test(value.request_id) ||
      typeof value.name !== "string" || !value.name || value.name.length > 80 ||
      !phases.includes(value.phase) || !Number.isSafeInteger(value.revision) || value.revision < 1 ||
      !Number.isSafeInteger(value.created_at) || value.created_at < 1 ||
      !Number.isSafeInteger(value.updated_at) || value.updated_at < value.created_at ||
      typeof value.cleanup_required !== "boolean" || typeof value.recoverable !== "boolean" ||
      value.server_id !== null && (typeof value.server_id !== "string" || !UUID.test(value.server_id)) ||
      value.registration_state !== null && !["pending", "active", "cancelled"].includes(value.registration_state)) {
    throw new Error("INSTALLER_UNAVAILABLE");
  }
  return { protocol: 1, request_id: value.request_id, name: value.name, phase: value.phase,
    revision: value.revision, created_at: value.created_at, updated_at: value.updated_at,
    cleanup_required: value.cleanup_required, server_id: value.server_id,
    registration_state: value.registration_state, recoverable: value.recoverable };
}

const VPN_JUMP_RESULT_FIELDS = ["jump_host", "jump_port", "jump_host_key_fingerprint"];
function safeVpnJumpPins(value) {
  const count = VPN_JUMP_RESULT_FIELDS.filter((field) => Object.hasOwn(value, field)).length;
  if (count === 0) return { fields: [], values: {} };
  if (count !== VPN_JUMP_RESULT_FIELDS.length ||
      typeof value.jump_host !== "string" ||
      !Number.isSafeInteger(value.jump_port) || value.jump_port < 1 || value.jump_port > 65535 ||
      typeof value.jump_host_key_fingerprint !== "string" ||
      !FINGERPRINT.test(value.jump_host_key_fingerprint)) throw new Error("INSTALLER_UNAVAILABLE");
  const endpoint = validateTargetHostKey({ host: value.jump_host, port: value.jump_port });
  return { fields: VPN_JUMP_RESULT_FIELDS,
    values: { jump_host: endpoint.host, jump_port: value.jump_port,
      jump_host_key_fingerprint: value.jump_host_key_fingerprint } };
}

function safeVpnSourceResult(action, value) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      value.protocol !== 1 || value.scope !== "entered_target" ||
      typeof value.host !== "string" || !Number.isSafeInteger(value.port) ||
      value.port < 1 || value.port > 65535 ||
      typeof value.host_key_fingerprint !== "string" ||
      !FINGERPRINT.test(value.host_key_fingerprint)) throw new Error("INSTALLER_UNAVAILABLE");
  const endpoint = validateTargetHostKey({ host: value.host, port: value.port });
  const route = safeVpnJumpPins(value);
  const base = { protocol: 1, scope: "entered_target", host: endpoint.host,
    port: value.port, host_key_fingerprint: value.host_key_fingerprint, ...route.values };
  const baseFields = ["protocol", "scope", "host", "port", "host_key_fingerprint", ...route.fields];
  if (action === "vpn-source-preview") {
    const hashes = ["source_manifest_sha256", "candidate_sha256", "installed_sha256", "state_sha256"];
    const maintenance = Object.hasOwn(value, "maintenance_required");
    if (!exactFields(value, [...baseFields, ...hashes, "expected", "change",
          "temporary_writes", "activation_writes", "cleanup_required", ...(maintenance ? ["maintenance_required"] : [])]) ||
        (maintenance && (value.maintenance_required !== true || value.change !== "update")) ||
        hashes.some((key) => typeof value[key] !== "string" || !HEX_SHA.test(value[key])) ||
        !exactFields(value.expected, hashes) ||
        hashes.some((key) => value.expected[key] !== value[key]) ||
        !["install", "update", "current"].includes(value.change) ||
        value.temporary_writes !== true || value.activation_writes !== false ||
        typeof value.cleanup_required !== "boolean") throw new Error("INSTALLER_UNAVAILABLE");
    return { ...base, ...Object.fromEntries(hashes.map((key) => [key, value[key]])),
      expected: Object.fromEntries(hashes.map((key) => [key, value[key]])),
      change: value.change, temporary_writes: true, activation_writes: false,
      cleanup_required: value.cleanup_required, ...(maintenance ? { maintenance_required: true } : {}) };
  }
  if (action === "vpn-source-apply") {
    if (!exactFields(value, [...baseFields, "installed", "changed", "cleanup_required",
          "source_manifest_sha256", "candidate_sha256"]) ||
        value.installed !== true || typeof value.changed !== "boolean" ||
        typeof value.cleanup_required !== "boolean" ||
        typeof value.source_manifest_sha256 !== "string" || !HEX_SHA.test(value.source_manifest_sha256) ||
        typeof value.candidate_sha256 !== "string" || !HEX_SHA.test(value.candidate_sha256)) {
      throw new Error("INSTALLER_UNAVAILABLE");
    }
    return { ...base, installed: true, changed: value.changed,
      cleanup_required: value.cleanup_required,
      source_manifest_sha256: value.source_manifest_sha256,
      candidate_sha256: value.candidate_sha256 };
  }
  if (!exactFields(value, [...baseFields, "recovered"]) ||
      value.recovered !== true && value.recovered !== false) throw new Error("INSTALLER_UNAVAILABLE");
  return { ...base, recovered: value.recovered };
}

function safeWgControlResult(action, value) {
  if (!value || typeof value !== "object" || Array.isArray(value) || value.protocol !== 1 ||
      value.scope !== "entered_target" || typeof value.host !== "string" ||
      !Number.isSafeInteger(value.port) || value.port < 1 || value.port > 65535 ||
      typeof value.host_key_fingerprint !== "string" || !FINGERPRINT.test(value.host_key_fingerprint)) {
    throw new Error("INSTALLER_UNAVAILABLE");
  }
  const endpoint = validateTargetHostKey({ host: value.host, port: value.port });
  const route = safeVpnJumpPins(value);
  const baseFields = ["protocol", "scope", "host", "port", "host_key_fingerprint", ...route.fields];
  const base = { protocol: 1, scope: "entered_target", host: endpoint.host,
    port: value.port, host_key_fingerprint: value.host_key_fingerprint, ...route.values };
  if (action === "wg-control-preview") {
    const fullFields = ["schema_version", "action", "writes", "state_revision", "source_revision",
      "installed_current", "socket_active", "service_active", "socket_enabled", "pending_recovery",
      "inventory_timer_active", "inventory_timer_enabled", "inventory_snapshot_present",
      "missing_dependencies", "apparmor_profile_present", "can_apply", "requires_service_restart"];
    const full = exactFields(value, [...baseFields, ...fullFields]) ||
      exactFields(value, [...baseFields, ...fullFields, "reason"]);
    if (value.schema_version !== 1 || value.action !== "preview" || value.writes !== false) {
      throw new Error("INSTALLER_UNAVAILABLE");
    }
    if (full) {
      const booleanFields = ["installed_current", "socket_active", "service_active", "socket_enabled",
        "pending_recovery", "inventory_timer_active", "inventory_timer_enabled",
        "inventory_snapshot_present", "apparmor_profile_present", "can_apply", "requires_service_restart"];
      if (!["state_revision", "source_revision"].every((key) => typeof value[key] === "string" && HEX_SHA.test(value[key])) ||
          booleanFields.some((key) => typeof value[key] !== "boolean") ||
          !Array.isArray(value.missing_dependencies) || value.missing_dependencies.length > WG_DEPENDENCIES.size ||
          new Set(value.missing_dependencies).size !== value.missing_dependencies.length ||
          value.missing_dependencies.some((name) => !WG_DEPENDENCIES.has(name)) ||
          (Object.hasOwn(value, "reason") ?
            !["RECOVERY_REQUIRED", "CONTROL_ACTIVE"].includes(value.reason) || value.can_apply !== false :
            value.can_apply !== true)) throw new Error("INSTALLER_UNAVAILABLE");
      return { ...base, ...Object.fromEntries(fullFields.map((key) => [key, value[key]])),
        ...(Object.hasOwn(value, "reason") ? { reason: value.reason } : {}) };
    }
    if (!exactFields(value, [...baseFields, "schema_version", "action", "writes",
          "can_apply", "pending_recovery", "reason"]) || value.can_apply !== false ||
        typeof value.pending_recovery !== "boolean" || !WG_REASONS.has(value.reason)) {
      throw new Error("INSTALLER_UNAVAILABLE");
    }
    return { ...base, schema_version: 1, action: "preview", writes: false,
      can_apply: false, pending_recovery: value.pending_recovery, reason: value.reason };
  }
  if (action === "wg-control-apply") {
    if (!exactFields(value, [...baseFields, "action", "socket_active", "service_active",
          "vpn_interface_changed", "inventory_timer_active", "inventory_snapshot_present", "source_revision"]) ||
        value.action !== "installed" || value.socket_active !== true || value.service_active !== true ||
        value.vpn_interface_changed !== false || value.inventory_timer_active !== true ||
        value.inventory_snapshot_present !== true || typeof value.source_revision !== "string" ||
        !HEX_SHA.test(value.source_revision)) throw new Error("INSTALLER_UNAVAILABLE");
    return { ...base, action: "installed", socket_active: true, service_active: true,
      vpn_interface_changed: false, inventory_timer_active: true, inventory_snapshot_present: true,
      source_revision: value.source_revision };
  }
  if (!exactFields(value, [...baseFields, "action", "changed"]) ||
      value.action !== "recovered" || typeof value.changed !== "boolean") {
    throw new Error("INSTALLER_UNAVAILABLE");
  }
  return { ...base, action: "recovered", changed: value.changed };
}

function safeAmneziaProvisionResult(action, value) {
  if (!value || typeof value !== "object" || Array.isArray(value) || value.protocol !== 1 ||
      value.scope !== "entered_target" || typeof value.host !== "string" ||
      !Number.isSafeInteger(value.port) || value.port < 1 || value.port > 65535 ||
      typeof value.host_key_fingerprint !== "string" || !FINGERPRINT.test(value.host_key_fingerprint)) {
    throw new Error("INSTALLER_UNAVAILABLE");
  }
  const endpoint = validateTargetHostKey({ host: value.host, port: value.port });
  const route = safeVpnJumpPins(value);
  const baseFields = ["protocol", "scope", "host", "port", "host_key_fingerprint", ...route.fields];
  const base = { protocol: 1, scope: "entered_target", host: endpoint.host,
    port: value.port, host_key_fingerprint: value.host_key_fingerprint, ...route.values };
  const common = [...baseFields, "schema_version", "action"];
  if (value.schema_version !== 1) throw new Error("INSTALLER_UNAVAILABLE");
  if (action === "amnezia-provision-preview") {
    const fullFields = ["writes", "target", "container", "listen_port", "subnet", "route_mode",
      "image_digest", "image_cached", "state_revision", "can_apply"];
    const full = exactFields(value, [...common, ...fullFields]) ||
      exactFields(value, [...common, ...fullFields, "reason"]);
    if (value.action !== "preview" || value.writes !== false || value.target !== "awg2" ||
        value.container !== "amnezia-awg2" || typeof value.can_apply !== "boolean") {
      throw new Error("INSTALLER_UNAVAILABLE");
    }
    if (full) {
      if (!Number.isSafeInteger(value.listen_port) || value.listen_port < 1 || value.listen_port > 65535 ||
          !canonicalPrivate24(value.subnet) || !["full", "split"].includes(value.route_mode) ||
          typeof value.image_digest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(value.image_digest) ||
          typeof value.image_cached !== "boolean" ||
          typeof value.state_revision !== "string" || !HEX_SHA.test(value.state_revision) ||
          (value.can_apply ? Object.hasOwn(value, "reason") : !PROVISION_FULL_REASONS.has(value.reason))) {
        throw new Error("INSTALLER_UNAVAILABLE");
      }
      return { ...base, schema_version: 1, action: "preview", writes: false, target: "awg2",
        container: "amnezia-awg2", listen_port: value.listen_port, subnet: value.subnet,
        route_mode: value.route_mode, image_digest: value.image_digest,
        image_cached: value.image_cached, state_revision: value.state_revision,
        can_apply: value.can_apply, ...(value.reason ? { reason: value.reason } : {}) };
    }
    if (!exactFields(value, [...common, "writes", "target", "container", "can_apply", "reason"]) ||
        value.can_apply !== false || !PROVISION_REASONS.has(value.reason)) {
      throw new Error("INSTALLER_UNAVAILABLE");
    }
    return { ...base, schema_version: 1, action: "preview", writes: false, target: "awg2",
      container: "amnezia-awg2", can_apply: false, reason: value.reason };
  }
  if (action === "amnezia-provision-apply") {
    if (!exactFields(value, [...common, "target", "container", "container_id", "image_id",
          "listen_port", "subnet", "route_mode", "recovery_required"]) ||
        value.action !== "installed" || value.target !== "awg2" || value.container !== "amnezia-awg2" ||
        typeof value.container_id !== "string" || !HEX_SHA.test(value.container_id) ||
        typeof value.image_id !== "string" || !/^sha256:[0-9a-f]{64}$/.test(value.image_id) ||
        !Number.isSafeInteger(value.listen_port) || value.listen_port < 1 || value.listen_port > 65535 ||
        !canonicalPrivate24(value.subnet) || !["full", "split"].includes(value.route_mode) ||
        value.recovery_required !== false) throw new Error("INSTALLER_UNAVAILABLE");
    return { ...base, schema_version: 1, action: "installed", target: "awg2",
      container: "amnezia-awg2", container_id: value.container_id, image_id: value.image_id,
      listen_port: value.listen_port, subnet: value.subnet, route_mode: value.route_mode,
      recovery_required: false };
  }
  if (!exactFields(value, [...common, "changed", "installed"]) &&
      !exactFields(value, [...common, "changed", "installed", "container_id"]) ||
      value.action !== "recovered" || typeof value.changed !== "boolean" ||
      typeof value.installed !== "boolean" ||
      (Object.hasOwn(value, "container_id") &&
        (value.installed !== true || typeof value.container_id !== "string" || !HEX_SHA.test(value.container_id)))) {
    throw new Error("INSTALLER_UNAVAILABLE");
  }
  return { ...base, schema_version: 1, action: "recovered", changed: value.changed,
    installed: value.installed, ...(value.container_id ? { container_id: value.container_id } : {}) };
}

function validAgentFeatures(value) {
  return exactFields(value, ["commands", "terminal", "files"]) &&
    ["commands", "terminal", "files"].every((key) => typeof value[key] === "boolean") &&
    (value.commands || !value.terminal && !value.files);
}

function safeAgentFeaturesResult(action, value) {
  const operation = action === "agent-features-preview" ? "preview" : "applied";
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("INSTALLER_UNAVAILABLE");
  const route = safeVpnJumpPins(value);
  const baseFields = ["protocol", "action", "scope", "host", "port", "host_key_fingerprint", ...route.fields,
    "server_id", "kind", "current", "desired", "hub_enabled", "hub_revision", "source_manifest_sha256"];
  const fields = operation === "preview" ? ["can_apply", "change_required", "recovery_required",
    "pending_features", "review_sha256", "temporary_writes", "activation_writes"] :
    ["applied", "changed", "fresh_metric_verified", "cleanup_required"];
  if (!exactFields(value, [...baseFields, ...fields]) || value.protocol !== 1 || value.action !== operation ||
      value.scope !== "entered_target" || value.kind !== "agent_only" ||
      typeof value.server_id !== "string" || !UUID.test(value.server_id) ||
      !FINGERPRINT.test(value.host_key_fingerprint) || !validAgentFeatures(value.current) ||
      !validAgentFeatures(value.desired) || typeof value.hub_enabled !== "boolean" ||
      !Number.isSafeInteger(value.hub_revision) || value.hub_revision < 0 ||
      typeof value.source_manifest_sha256 !== "string" || !HEX_SHA.test(value.source_manifest_sha256)) {
    throw new Error("INSTALLER_UNAVAILABLE");
  }
  const endpoint = validateTargetHostKey({ host: value.host, port: value.port });
  if (operation === "preview" ?
      ["can_apply", "change_required", "recovery_required"].some((key) => typeof value[key] !== "boolean") ||
      value.pending_features !== null && !validAgentFeatures(value.pending_features) ||
      value.review_sha256 !== null && (typeof value.review_sha256 !== "string" || !HEX_SHA.test(value.review_sha256)) ||
      value.can_apply && value.review_sha256 === null ||
      value.temporary_writes !== true || value.activation_writes !== false :
      value.applied !== true || typeof value.changed !== "boolean" || value.fresh_metric_verified !== true ||
      value.cleanup_required !== false || value.hub_enabled !== value.desired.commands ||
      ["commands", "terminal", "files"].some((key) => value.current[key] !== value.desired[key])) {
    throw new Error("INSTALLER_UNAVAILABLE");
  }
  return { ...Object.fromEntries([...baseFields, ...fields].map((key) => [key, value[key]])),
    host: endpoint.host, ...route.values };
}

function validServerPlatform(platform) {
  if (!platform || typeof platform !== "object" || Array.isArray(platform)) return false;
  const legacy = Object.hasOwn(platform, "ubuntu_version");
  const keys = legacy ? ["ubuntu_version", "python_version", "systemd_version"] :
    ["distribution", "version", "python_version", "systemd_version"];
  if (Object.keys(platform).length !== keys.length || keys.some((key) =>
      !Object.hasOwn(platform, key) || typeof platform[key] !== "string" || platform[key].length > 64)) return false;
  const distribution = legacy ? "ubuntu" : platform.distribution;
  const version = legacy ? platform.ubuntu_version : platform.version;
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(distribution) ||
      !/^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/.test(version)) return false;
  const [minimumMajor, minimumMinor] = SOVAGRID_MIN_PYTHON.split(".").map(Number);
  const python = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?$/.exec(platform.python_version);
  if (!python || python.slice(1).filter((part) => part !== undefined).some((part) => !Number.isSafeInteger(Number(part))) ||
      Number(python[1]) < minimumMajor || Number(python[1]) === minimumMajor && Number(python[2]) < minimumMinor) return false;
  return /^(0|[1-9][0-9]*)$/.test(platform.systemd_version) &&
    Number.isSafeInteger(Number(platform.systemd_version)) && Number(platform.systemd_version) >= Number(SOVAGRID_MIN_SYSTEMD);
}

export function safeAgentResult(action, value) {
  if (action.startsWith("agent-features-")) return safeAgentFeaturesResult(action, value);
  if (action.startsWith("amnezia-provision-")) return safeAmneziaProvisionResult(action, value);
  if (action.startsWith("wg-control-")) return safeWgControlResult(action, value);
  if (action.startsWith("vpn-source-")) return safeVpnSourceResult(action, value);
  if (action === "list") {
    if (!Array.isArray(value) || value.length > 256) throw new Error("INSTALLER_UNAVAILABLE");
    return value.map(safeAgentRecord);
  }
  if (action === "interrupt") {
    if (!value || value.protocol !== 1 || value.cancel_requested !== true ||
        value.request_id !== null && (typeof value.request_id !== "string" || !UUID.test(value.request_id))) {
      throw new Error("INSTALLER_UNAVAILABLE");
    }
    return { protocol: 1, request_id: value.request_id, cancel_requested: true };
  }
  if (action === "cleanup" && value?.removed === true) {
    if (value.protocol !== 1 || typeof value.request_id !== "string" || !UUID.test(value.request_id) ||
        value.active !== false) throw new Error("INSTALLER_UNAVAILABLE");
    return { protocol: 1, request_id: value.request_id, removed: true, active: false };
  }
  const record = safeAgentRecord(value);
  if (action === "prepare" || action === "resume") {
    if (value.writes !== true || value.activation_writes !== false ||
        typeof value.hub_fingerprint !== "string" ||
        !FINGERPRINT.test(value.hub_fingerprint) || !validServerPlatform(value.platform) ||
        !value.source_commits || typeof value.source_commits !== "object" ||
        Array.isArray(value.source_commits)) throw new Error("INSTALLER_UNAVAILABLE");
    const components = ["sovagrid-blueprint", "sovagrid-hub", "sovagrid-web",
      "sovagrid-agent", "sovagrid-vpn"];
    if (Object.keys(value.source_commits).length !== components.length ||
        components.some((key) => !/^[0-9a-f]{40}$/.test(value.source_commits[key]))) {
      throw new Error("INSTALLER_UNAVAILABLE");
    }
    return { ...record, writes: true, activation_writes: false,
      hub_fingerprint: value.hub_fingerprint,
      platform: { ...value.platform },
      source_commits: Object.fromEntries(components.map((key) => [key, value.source_commits[key]])) };
  }
  if (action === "cleanup") {
    if (value.removed !== false || value.active !== true) throw new Error("INSTALLER_UNAVAILABLE");
    return { ...record, removed: false, active: true };
  }
  return record;
}

export function agentTimeoutMs(action) {
  if (action === "agent-features-preview") return 240000;
  if (action === "agent-features-apply") return 480000;
  if (action === "amnezia-provision-preview") return 120000;
  if (action === "amnezia-provision-apply") return 480000;
  if (action === "amnezia-provision-recover") return 180000;
  if (action === "wg-control-preview") return 120000;
  if (action === "wg-control-apply") return 720000;
  if (action === "wg-control-recover") return 450000;
  return ["status", "list", "interrupt"].includes(action) ? 10000 : 720000;
}

export function proxyAgent(action, payload, token, { socketPath = AGENT_SOCKET,
  timeoutMs = agentTimeoutMs(action) } = {}) {
  if (!AGENT_ACTIONS.has(action) || typeof token !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(token)) {
    throw new Error("AUTH_REQUIRED");
  }
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ path: socketPath });
    const request = Buffer.from(JSON.stringify({ action, session_token: token, payload }) + "\n", "utf8");
    let output = Buffer.alloc(0);
    let settled = false;
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      request.fill(0);
      output.fill(0);
      socket.destroy();
      if (error) reject(error);
      else resolve(result);
    };
    socket.setTimeout(timeoutMs, () => finish(new Error("INSTALLER_UNAVAILABLE")));
    socket.on("error", () => finish(new Error("INSTALLER_UNAVAILABLE")));
    socket.on("close", () => finish(new Error("INSTALLER_UNAVAILABLE")));
    socket.on("connect", () => socket.end(request));
    socket.on("data", (chunk) => {
      if (settled) return;
      if (output.length + chunk.length > MAX_AGENT_REPLY) {
        finish(new Error("INSTALLER_UNAVAILABLE"));
        return;
      }
      output = Buffer.concat([output, chunk]);
      const newline = output.indexOf(0x0a);
      if (newline === -1) return;
      if (newline !== output.length - 1) {
        finish(new Error("INSTALLER_UNAVAILABLE"));
        return;
      }
      try {
        const response = JSON.parse(output.subarray(0, newline).toString("utf8"));
        if (!response || typeof response !== "object" || Array.isArray(response)) throw new Error();
        if (response.ok === true && Object.keys(response).length === 2 && Object.hasOwn(response, "result")) {
          const result = safeAgentResult(action, response.result);
          if ((action.startsWith("vpn-source-") || action.startsWith("wg-control-") ||
               action.startsWith("amnezia-provision-")) &&
              (result.host !== payload.host || result.port !== payload.port ||
               result.host_key_fingerprint !== payload.fingerprint ||
               (payload.jump ?
                 result.jump_host !== payload.jump.host || result.jump_port !== payload.jump.port ||
                   result.jump_host_key_fingerprint !== payload.jump.fingerprint :
                 VPN_JUMP_RESULT_FIELDS.some((field) => Object.hasOwn(result, field))))) {
            throw new Error("INSTALLER_UNAVAILABLE");
          }
          if ((action === "amnezia-provision-preview" && result.state_revision !== undefined) ||
              action === "amnezia-provision-apply") {
            if (result.listen_port !== payload.listen_port || result.subnet !== payload.subnet ||
                result.route_mode !== payload.route_mode) throw new Error("INSTALLER_UNAVAILABLE");
          }
          finish(null, result);
        } else if (response.ok === false && typeof response.error === "string" &&
                   AGENT_ERRORS.has(response.error) &&
                   Object.keys(response).every((key) => ["ok", "error", "request_id"].includes(key)) &&
                   (response.request_id === undefined ||
                     typeof response.request_id === "string" && UUID.test(response.request_id))) {
          const error = new Error(response.error);
          if (response.request_id !== undefined) error.requestId = response.request_id;
          finish(error);
        } else throw new Error();
      } catch (error) {
        finish(error?.message === "INSTALLER_UNAVAILABLE" ? error : new Error("INSTALLER_UNAVAILABLE"));
      }
    });
  });
}

export async function requireUnrestrictedAdmin(authorization, { fetchImpl = fetch } = {}) {
  if (typeof authorization !== "string" || !BEARER.test(authorization)) {
    throw new Error("AUTH_REQUIRED");
  }
  let reply;
  try {
    reply = await fetchImpl(HUB_ACCESS_URL, { method: "GET", headers: { Authorization: authorization },
      cache: "no-store", redirect: "error", signal: AbortSignal.timeout(3000) });
  } catch { throw new Error("HUB_UNAVAILABLE"); }
  if (reply.status === 401) throw new Error("AUTH_REQUIRED");
  if (reply.status === 403) throw new Error("ADMIN_FORBIDDEN");
  if (reply.status !== 200) throw new Error("HUB_UNAVAILABLE");
  let access;
  try {
    const contentLength = Number(reply.headers.get("content-length"));
    if (Number.isFinite(contentLength) && contentLength > 2048) throw new Error("large response");
    const raw = await reply.text();
    if (Buffer.byteLength(raw, "utf8") > 2048) throw new Error("large response");
    access = JSON.parse(raw)?.access;
  } catch { throw new Error("HUB_UNAVAILABLE"); }
  if (!access || typeof access !== "object" || Array.isArray(access) ||
      !["all", "selected"].includes(access.mode) ||
      typeof access.unrestricted_admin !== "boolean" ||
      !Number.isSafeInteger(access.revision) || access.revision < 0) {
    throw new Error("HUB_UNAVAILABLE");
  }
  if (access.mode !== "all" || access.unrestricted_admin !== true) {
    throw new Error("ADMIN_FORBIDDEN");
  }
}

function restoreArtifacts(value, received = false) {
  if (!exactFields(value, Object.keys(RESTORE_LIMITS))) throw new Error("INVALID_INPUT");
  for (const [part, item] of Object.entries(value)) {
    if (!exactFields(item, received ? ["bytes", "sha256", "received", "complete"] : ["bytes", "sha256"]) ||
        !Number.isSafeInteger(item.bytes) || item.bytes < 1 || item.bytes > RESTORE_LIMITS[part] ||
        typeof item.sha256 !== "string" || !HEX_SHA.test(item.sha256) ||
        received && (!Number.isSafeInteger(item.received) || item.received < 0 || item.received > item.bytes ||
          typeof item.complete !== "boolean" || item.complete !== (item.received === item.bytes))) {
      throw new Error("INVALID_INPUT");
    }
  }
  if (Object.values(value).reduce((total, item) => total + item.bytes, 0) > 16 * 1024 ** 3)
    throw new Error("INVALID_INPUT");
  return value;
}

export function validateRestorePayload(action, value) {
  if (!RESTORE_ACTIONS.has(action)) throw new Error("INVALID_INPUT");
  const id = (item) => typeof item === "string" && RESTORE_ID.test(item);
  if (action === "list") {
    if (!exactFields(value, [])) throw new Error("INVALID_INPUT");
    return {};
  }
  if (action === "import-init") {
    if (!exactFields(value, ["source_id", "archive_id", "artifacts"]) ||
        !id(value.source_id) || !id(value.archive_id)) throw new Error("INVALID_INPUT");
    restoreArtifacts(value.artifacts);
    return value;
  }
  if (action === "import-chunk") {
    if (!exactFields(value, ["source_id", "part", "offset", "length", "sha256"]) ||
        !id(value.source_id) || !Object.hasOwn(RESTORE_LIMITS, value.part) ||
        !Number.isSafeInteger(value.offset) || value.offset < 0 ||
        !Number.isSafeInteger(value.length) || value.length < 1 || value.length > RESTORE_CHUNK ||
        value.offset + value.length > RESTORE_LIMITS[value.part] ||
        typeof value.sha256 !== "string" || !HEX_SHA.test(value.sha256)) throw new Error("INVALID_INPUT");
    return value;
  }
  if (["status", "import-status", "import-delete"].includes(action)) {
    const key = action === "status" ? "operation_id" : "source_id";
    if (!exactFields(value, [key, ...(action === "import-delete" ? ["confirm"] : [])]) ||
        !id(value[key]) || action === "import-delete" && value.confirm !== true) throw new Error("INVALID_INPUT");
    return value;
  }
  const fields = ["operation_id", ...(action === "prepare" ? ["source"] :
    ["start", "recover", "retry"].includes(action) ? ["expected_revision", "confirm",
      ...(action === "start" ? ["apply_review_sha256"] : action === "retry" ? ["terminal_sha256"] : [])] : [])];
  const selected = validateVpnActionRoute(value, fields);
  if (!id(value.operation_id)) throw new Error("INVALID_INPUT");
  if (action === "prepare" && (!exactFields(value.source, ["kind", "id"]) ||
      !["backup", "upload"].includes(value.source.kind) || !id(value.source.id))) throw new Error("INVALID_INPUT");
  if (["start", "recover", "retry"].includes(action)) {
    if (value.confirm !== true || typeof value.expected_revision !== "string" || !HEX_SHA.test(value.expected_revision) ||
        action === "start" && (typeof value.apply_review_sha256 !== "string" || !HEX_SHA.test(value.apply_review_sha256)) ||
        action === "retry" && (typeof value.terminal_sha256 !== "string" || !HEX_SHA.test(value.terminal_sha256))) throw new Error("INVALID_INPUT");
  }
  return { ...selected, ...Object.fromEntries(fields.map((key) => [key, value[key]])) };
}

export function safeRestoreResult(action, value) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      value.protocol !== "sovagrid-web-restore-v1") throw new Error("INSTALLER_UNAVAILABLE");
  if (action === "list") {
    if (!exactFields(value, ["protocol", "operations"]) || !Array.isArray(value.operations) || value.operations.length > 8)
      throw new Error("INSTALLER_UNAVAILABLE");
    return { protocol: value.protocol, operations: value.operations.map((item) => safeRestoreResult("status", item)) };
  }
  if (action.startsWith("import-")) {
    if (typeof value.source_id !== "string" || !RESTORE_ID.test(value.source_id)) throw new Error("INSTALLER_UNAVAILABLE");
    if (action === "import-delete") {
      if (!exactFields(value, ["protocol", "source_id", "deleted"]) || value.deleted !== true) throw new Error("INSTALLER_UNAVAILABLE");
      return value;
    }
    try { restoreArtifacts(value.artifacts, true); } catch { throw new Error("INSTALLER_UNAVAILABLE"); }
    if (!exactFields(value, ["protocol", "source_id", "archive_id", "max_chunk_bytes", "pending_chunk", "complete", "artifacts"]) ||
        typeof value.archive_id !== "string" || !RESTORE_ID.test(value.archive_id) ||
        value.max_chunk_bytes !== RESTORE_CHUNK || typeof value.complete !== "boolean" ||
        value.complete !== Object.values(value.artifacts).every((item) => item.complete)) throw new Error("INSTALLER_UNAVAILABLE");
    if (value.pending_chunk !== null) {
      try { validateRestorePayload("import-chunk", { source_id: value.source_id, ...value.pending_chunk }); }
      catch { throw new Error("INSTALLER_UNAVAILABLE"); }
    }
    return value;
  }
  const fields = ["protocol", "operation_id", "created_at", "source", "archive_id", "route", "phase", "worker_active",
    "progress", "target", "error", "expected_revision"];
  if (!exactFields(value, fields) || typeof value.operation_id !== "string" || !RESTORE_ID.test(value.operation_id) ||
      typeof value.archive_id !== "string" || !RESTORE_ID.test(value.archive_id) ||
      !Number.isSafeInteger(value.created_at) || value.created_at < 1 || value.created_at > 253402300799 ||
      !exactFields(value.source, ["kind", "id"]) || !["backup", "upload"].includes(value.source.kind) ||
      typeof value.source.id !== "string" || !RESTORE_ID.test(value.source.id) ||
      typeof value.phase !== "string" || !/^[a-z_]{1,48}$/.test(value.phase) ||
      typeof value.worker_active !== "boolean" || typeof value.progress !== "string" || value.progress.length > 256 ||
      typeof value.expected_revision !== "string" || !HEX_SHA.test(value.expected_revision) ||
      value.error !== null && !RESTORE_ERRORS.has(value.error)) throw new Error("INSTALLER_UNAVAILABLE");
  const routeFields = ["host", "port", "username", "fingerprint"];
  const route = value.route;
  if (!exactFields(route, [...routeFields, ...(Object.hasOwn(route ?? {}, "jump") ? ["jump"] : [])]) ||
      typeof route.host !== "string" || route.host.length > 253 || !Number.isSafeInteger(route.port) ||
      route.port < 1 || route.port > 65535 || typeof route.username !== "string" || !USERNAME.test(route.username) ||
      typeof route.fingerprint !== "string" || !FINGERPRINT.test(route.fingerprint) ||
      route.jump && (!exactFields(route.jump, routeFields) || typeof route.jump.host !== "string" ||
        route.jump.host.length > 253 || !Number.isSafeInteger(route.jump.port) || route.jump.port < 1 || route.jump.port > 65535 ||
        typeof route.jump.username !== "string" || !USERNAME.test(route.jump.username) ||
        typeof route.jump.fingerprint !== "string" || !FINGERPRINT.test(route.jump.fingerprint))) throw new Error("INSTALLER_UNAVAILABLE");
  if (value.target !== null) {
    const target = value.target;
    const allowed = ["protocol", "operation_id", "archive_id", "request_sha256", "registered", "phase", "backend_supported",
      "target_ready", "apply_available", "blockers", "apply_review_sha256", "worker_active", "retry_available",
      "retry_in_progress", "terminal_sha256", "error", "preview"];
    if (!target || typeof target !== "object" || Array.isArray(target) || Object.keys(target).some((key) => !allowed.includes(key)) ||
        target.protocol !== "sovagrid-portable-restore-target-v1" || target.operation_id !== value.operation_id ||
        target.archive_id !== value.archive_id || typeof target.request_sha256 !== "string" || !HEX_SHA.test(target.request_sha256) ||
        typeof target.phase !== "string" || !/^[a-z_]{1,48}$/.test(target.phase) ||
        ["registered", "worker_active", "retry_available", "retry_in_progress"].some((key) =>
          Object.hasOwn(target, key) && typeof target[key] !== "boolean") ||
        ["apply_review_sha256", "terminal_sha256"].some((key) => Object.hasOwn(target, key) && target[key] !== null &&
          (typeof target[key] !== "string" || !HEX_SHA.test(target[key]))) ||
        target.error !== undefined && target.error !== null &&
          (typeof target.error !== "string" || !/^[A-Z][A-Z0-9_]{0,63}$/.test(target.error)) ||
        !["backend_supported", "target_ready", "apply_available"].every((key) => typeof target[key] === "boolean") ||
        !Array.isArray(target.blockers) || target.blockers.length > 256 ||
        target.blockers.some((code) => typeof code !== "string" || !/^[A-Z][A-Z0-9_]{0,63}$/.test(code)) ||
        target.apply_available && (!target.backend_supported || !target.target_ready || target.blockers.length ||
          typeof target.apply_review_sha256 !== "string" || !HEX_SHA.test(target.apply_review_sha256))) throw new Error("INSTALLER_UNAVAILABLE");
    if (target.preview !== undefined) {
      const preview = target.preview;
      if (!preview || typeof preview !== "object" || Array.isArray(preview) ||
          Object.keys(preview).some((key) => !["target_free_bytes", "required_free_bytes", "target_empty", "policy"].includes(key)) ||
          ["target_free_bytes", "required_free_bytes"].some((key) => Object.hasOwn(preview, key) &&
            (!Number.isSafeInteger(preview[key]) || preview[key] < 0)) ||
          Object.hasOwn(preview, "target_empty") && typeof preview.target_empty !== "boolean") throw new Error("INSTALLER_UNAVAILABLE");
      // The root adapter validates the full/v2 Core policy and exposes only
      // this public subset. Internal fields or extensions must not pass here.
      if (preview.policy !== undefined && (!exactFields(preview.policy,
          ["queued_jobs", "telegram_confirmations", "vpn", "public_address_override"]) ||
          preview.policy.queued_jobs !== "cancel" || preview.policy.telegram_confirmations !== "cancel" ||
          preview.policy.vpn !== "restore_configuration_down" || preview.policy.public_address_override !== false))
        throw new Error("INSTALLER_UNAVAILABLE");
    }
  }
  return value;
}

export function proxyRestore(action, payload, token, { binary = null, socketPath = AGENT_SOCKET, timeoutMs = 600000 } = {}) {
  validateRestorePayload(action, payload);
  if (typeof token !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(token)) throw new Error("AUTH_REQUIRED");
  if (action === "import-chunk" && (!Buffer.isBuffer(binary) || binary.length !== payload.length) ||
      action !== "import-chunk" && binary !== null) throw new Error("INVALID_INPUT");
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ path: socketPath });
    const header = Buffer.from(JSON.stringify({ action: `restore-${action}`, session_token: token, payload }) + "\n");
    let output = Buffer.alloc(0), settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true; header.fill(0); output.fill(0); socket.destroy();
      if (error) reject(error); else resolve(value);
    };
    socket.setTimeout(timeoutMs, () => finish(new Error("INSTALLER_UNAVAILABLE")));
    socket.on("error", () => finish(new Error("INSTALLER_UNAVAILABLE")));
    socket.on("close", () => finish(new Error("INSTALLER_UNAVAILABLE")));
    socket.on("connect", () => { socket.write(header); socket.end(binary || undefined); });
    socket.on("data", (part) => {
      if (output.length + part.length > MAX_AGENT_REPLY) { finish(new Error("INSTALLER_UNAVAILABLE")); return; }
      output = Buffer.concat([output, part]);
      const end = output.indexOf(10);
      if (end < 0) return;
      if (end !== output.length - 1) { finish(new Error("INSTALLER_UNAVAILABLE")); return; }
      try {
        const result = JSON.parse(output.subarray(0, end).toString("utf8"));
        if (exactFields(result, ["ok", "result"]) && result.ok === true) finish(null, safeRestoreResult(action, result.result));
        else if (exactFields(result, ["ok", "error"]) && result.ok === false && RESTORE_ERRORS.has(result.error))
          finish(new Error(result.error));
        else throw new Error();
      } catch { finish(new Error("INSTALLER_UNAVAILABLE")); }
    });
  });
}

async function restoreBinaryBody(req, expected) {
  if (req.headers["content-type"] !== "application/octet-stream") throw new Error("INVALID_INPUT");
  const parts = []; let size = 0;
  for await (const part of req) {
    size += part.length;
    if (size > expected || size > RESTORE_CHUNK) throw new Error("INVALID_INPUT");
    parts.push(part);
  }
  if (size !== expected) throw new Error("INVALID_INPUT");
  return Buffer.concat(parts, size);
}

export function safeAmneziaPreview(raw, expectedTarget) {
  let value;
  try { value = JSON.parse(raw); }
  catch { throw new Error("SETUP_UNAVAILABLE"); }
  const target = value?.target;
  const marker = ["absent", "valid", "unsafe"];
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      value.schema_version !== 1 || value.action !== "preview" || value.writes !== false ||
      value.selected_target !== expectedTarget || !marker.includes(value.marker) ||
      !marker.includes(value.other_marker) ||
      ["socket_active", "service_active", "installer_ready", "installed_current", "can_arm"]
        .some((key) => typeof value[key] !== "boolean") ||
      !target || typeof target !== "object" || Array.isArray(target) ||
      typeof target.ready !== "boolean") {
    throw new Error("SETUP_UNAVAILABLE");
  }
  const result = { protocol: 1, target: expectedTarget, enrolled: target.ready,
    marker: value.marker, other_marker: value.other_marker,
    socket_active: value.socket_active, service_active: value.service_active,
    installer_ready: value.installer_ready, installed_current: value.installed_current,
    can_arm: value.can_arm };
  if (target.ready) {
    if (typeof target.container_id !== "string" || !/^[a-f0-9]{64}$/.test(target.container_id) ||
        !Number.isSafeInteger(target.configured_clients) || target.configured_clients < 0 ||
        !Array.isArray(target.owned_clients) || target.owned_clients.length > target.configured_clients) {
      throw new Error("SETUP_UNAVAILABLE");
    }
    result.container_id = target.container_id;
    result.configured_clients = target.configured_clients;
    result.owned_clients = target.owned_clients.length;
  } else {
    result.reason = target.reason === (expectedTarget === "awg2" ? "AWG2" : "WireGuard") + " is not enrolled"
      ? "NOT_ENROLLED" : "UNAVAILABLE";
  }
  return result;
}

async function withJumpSocket(jump, target, options, operation) {
  const clientFactory = options.jumpClientFactory ?? options.clientFactory ?? (() => new Client());
  const timeoutMs = options.timeoutMs ?? 20000;
  const privateKey = jump.method === "private_key" ? Buffer.from(jump.private_key, "utf8") : null;
  let client;
  try { client = clientFactory(); }
  catch {
    privateKey?.fill(0); clearCredentials(jump); throw new Error("SSH_UNAVAILABLE");
  }
  let socket;
  try {
    socket = await new Promise((resolve, reject) => {
      let settled = false, keyVerified = false, keyChanged = false, keyboardAnswered = false;
      const finish = (error, result) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (error) reject(error); else resolve(result);
      };
      const timer = setTimeout(() => finish(new Error("SSH_UNAVAILABLE")), timeoutMs);
      client.on("error", () => finish(new Error(keyChanged ? "HOST_KEY_CHANGED" :
        keyVerified ? "AUTH_FAILED" : "SSH_UNAVAILABLE")));
      client.on("close", () => finish(new Error(keyChanged ? "HOST_KEY_CHANGED" :
        keyVerified ? "AUTH_FAILED" : "SSH_UNAVAILABLE")));
      if (jump.method === "password") {
        client.on("keyboard-interactive", (_name, _instructions, _language, prompts, done) => {
          const accepted = !keyboardAnswered && Array.isArray(prompts) && prompts.length === 1 &&
            prompts[0]?.echo === false && passwordChallenge(prompts[0].prompt);
          if (accepted) keyboardAnswered = true;
          done(accepted ? [jump.password] : []);
        });
      }
      client.on("ready", () => {
        try {
          client.forwardOut("127.0.0.1", 0, target.host, target.port,
            (error, channel) => finish(error || !channel ? new Error("SSH_UNAVAILABLE") : null, channel));
        } catch { finish(new Error("SSH_UNAVAILABLE")); }
      });
      try {
        client.connect({ host: jump.host, port: jump.port, username: jump.username,
          readyTimeout: Math.min(timeoutMs, 10000), tryKeyboard: jump.method === "password",
          ...(jump.method === "password" ? { password: jump.password } :
            { privateKey, passphrase: jump.passphrase || undefined }),
          hostVerifier: (key) => {
            try {
              if (sameFingerprint(hostKey(key).fingerprint, jump.fingerprint)) {
                keyVerified = true;
                return true;
              }
            } catch { /* Malformed jump key is never trusted. */ }
            keyChanged = true;
            return false;
          },
        });
      } catch { finish(new Error("SSH_UNAVAILABLE")); }
    });
    return await operation(socket);
  } finally {
    try { socket?.destroy?.(); } catch { /* The forwarded channel may already be closed. */ }
    try { client.end(); } catch { /* Cleanup must continue. */ }
    try { client.destroy?.(); } catch { /* A stalled jump must not retain credentials. */ }
    privateKey?.fill(0);
    clearCredentials(jump);
  }
}

function inspectSSHHostKey(host, port, { clientFactory = () => new Client(), timeoutMs = 8000,
  sock = null } = {}) {
  return new Promise((resolve, reject) => {
    const client = clientFactory();
    let settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      queueMicrotask(() => client.end());
      if (error) reject(error);
      else resolve(value);
    };
    const timer = setTimeout(() => finish(new Error("SSH_UNAVAILABLE")), timeoutMs);
    client.on("error", () => finish(new Error("SSH_UNAVAILABLE")));
    client.on("close", () => finish(new Error("SSH_UNAVAILABLE")));
    try {
      client.connect({ host, port, ...(sock ? { sock } : {}), username: "sovagrid-probe",
        readyTimeout: Math.min(timeoutMs, 7000), tryKeyboard: false,
        hostVerifier: (key) => {
          try { finish(null, { protocol: 1, port, ...hostKey(key),
            host_key_blob: key.toString("base64") }); }
          catch { finish(new Error("SSH_UNAVAILABLE")); }
          return false; // Inspection never authenticates.
        },
      });
    } catch { finish(new Error("SSH_UNAVAILABLE")); }
  });
}

export function inspectHostKey(options = {}) {
  return inspectSSHHostKey(TARGET, PORT, options);
}

export async function inspectTargetHostKey(raw, options = {}) {
  try {
    const target = validateTargetHostKey(raw);
    const inspect = (sock) => inspectSSHHostKey(target.host, target.port,
      { ...options, ...(sock ? { sock } : {}) });
    const key = target.jump ? await withJumpSocket(target.jump, target, options, inspect) : await inspect();
    // The probe never authenticates to the target. Subsequent connections
    // verify both SSH host keys again against the administrator's pins.
    return { ...key, scope: "entered_target", host: target.host, reverify_required: true,
      ...(target.jump ? { jump_host: target.jump.host, jump_port: target.jump.port,
        jump_host_key_fingerprint: target.jump.fingerprint } : {}) };
  } finally { clearCredentials(raw); }
}

function clearCredentials(value) {
  if (!value || typeof value !== "object") return;
  for (const key of ["password", "private_key", "passphrase", "data"]) {
    if (Object.hasOwn(value, key)) value[key] = "";
  }
  if (Object.hasOwn(value, "jump")) clearCredentials(value.jump);
}

function passwordChallenge(prompt) {
  if (typeof prompt !== "string" || prompt.length > 200 || /[\u0000-\u001f\u007f]/.test(prompt)) return false;
  if (/(?:otp|one[- ]time|verification|security\s+code|2fa|two[- ]factor|authenticator|token|\bpin\b|passphrase|код|однораз|токен|пин)/iu.test(prompt)) {
    return false;
  }
  return /\bpassword\b|пароль/iu.test(prompt);
}

function targetStatusKind(output, code, signal) {
  if (code !== 0 || signal) return "unknown";
  const match = /^SG_STATUS_V1:(managed|agent_only|missing|conflict|unsupported|unknown)\n?$/.exec(
    output.toString("utf8"));
  return match?.[1] ?? "unknown";
}

function probeTargetReadOnly(raw, { clientFactory = () => new Client(), timeoutMs = 20000,
  sock = null } = {},
  { command, input, failureCode, parse }) {
  let value;
  try { value = validateTargetStatus(raw); }
  catch (error) { clearCredentials(raw); throw error; }
  return new Promise((resolve, reject) => {
    const privateKey = value.method === "private_key" ? Buffer.from(value.private_key, "utf8") : null;
    let client;
    try { client = clientFactory(); }
    catch {
      privateKey?.fill(0);
      clearCredentials(value);
      clearCredentials(raw);
      reject(new Error("SSH_UNAVAILABLE"));
      return;
    }
    let settled = false;
    let keyChanged = false;
    let keyVerified = false;
    let authenticated = false;
    let keyboardAnswered = false;
    let stream;
    const output = Buffer.alloc(MAX_STATUS_OUTPUT);
    let outputBytes = 0;
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { stream?.close?.(); } catch { /* Closing an already closed channel is harmless. */ }
      try { client.end(); } catch { /* Other cleanup must still run. */ }
      if (error) {
        try { client.destroy?.(); } catch { /* A stalled socket must not block cleanup. */ }
      }
      privateKey?.fill(0);
      output.fill(0);
      clearCredentials(value);
      clearCredentials(raw);
      if (error) reject(error);
      else resolve(result);
    };
    const timer = setTimeout(() => finish(new Error(authenticated ? failureCode : "SSH_UNAVAILABLE")), timeoutMs);
    client.on("error", () => finish(new Error(keyChanged ? "HOST_KEY_CHANGED" :
      authenticated ? failureCode : keyVerified ? "AUTH_FAILED" : "SSH_UNAVAILABLE")));
    client.on("close", () => finish(new Error(keyChanged ? "HOST_KEY_CHANGED" :
      authenticated ? failureCode : keyVerified ? "AUTH_FAILED" : "SSH_UNAVAILABLE")));
    if (value.method === "password") {
      client.on("keyboard-interactive", (_name, _instructions, _language, prompts, done) => {
        // Some Ubuntu SSH servers offer password only through keyboard-interactive.
        // Never answer a second-factor, echoed, or multi-question challenge.
        const oneSecretPrompt = !keyboardAnswered && Array.isArray(prompts) && prompts.length === 1 &&
          prompts[0]?.echo === false && passwordChallenge(prompts[0].prompt);
        if (oneSecretPrompt) keyboardAnswered = true;
        done(oneSecretPrompt ? [value.password] : []);
      });
    }
    client.on("ready", () => {
      authenticated = true;
      try { client.exec(command, { pty: false }, (error, channel) => {
        if (settled) { channel?.close?.(); return; }
        if (error || !channel) { finish(new Error(failureCode)); return; }
        stream = channel;
        let stderrBytes = 0;
        stream.stderr.on("data", (chunk) => {
          stderrBytes += Buffer.byteLength(chunk);
          if (stderrBytes > 1024) finish(new Error(failureCode));
        });
        stream.on("data", (chunk) => {
          if (settled) return;
          const piece = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          if (outputBytes + piece.length > MAX_STATUS_OUTPUT) {
            finish(new Error(failureCode));
          } else {
            piece.copy(output, outputBytes);
            outputBytes += piece.length;
          }
        });
        stream.on("error", () => finish(new Error(failureCode)));
        stream.on("close", (code, signal) => {
          if (settled) return;
          try { finish(null, parse(output.subarray(0, outputBytes), code, signal, value)); }
          catch { finish(new Error(failureCode)); }
        });
        try { stream.end(input); }
        catch { finish(new Error(failureCode)); }
      }); }
      catch { finish(new Error(failureCode)); }
    });
    try {
      client.connect({ host: value.host, port: value.port, ...(sock ? { sock } : {}),
        username: value.username,
        readyTimeout: Math.min(timeoutMs, 10000), tryKeyboard: value.method === "password",
        ...(value.method === "password" ? { password: value.password } :
          { privateKey, passphrase: value.passphrase || undefined }),
        hostVerifier: (key) => {
          try {
            if (sameFingerprint(hostKey(key).fingerprint, value.fingerprint)) {
              keyVerified = true;
              return true;
            }
          } catch { /* Reject malformed host key. */ }
          keyChanged = true;
          return false;
        },
      });
    } catch { finish(new Error("SSH_UNAVAILABLE")); }
  });
}

export function probeTargetStatus(raw, options = {}) {
  let route;
  try { route = validateTargetRouteStatus(raw); }
  catch (error) { clearCredentials(raw); throw error; }
  const run = (sock) => probeTargetReadOnly(route.target, { ...options, ...(sock ? { sock } : {}) },
    { command: STATUS_COMMAND, input: STATUS_SCRIPT,
      failureCode: "STATUS_UNAVAILABLE", parse: (output, code, signal, value) =>
        ({ protocol: 1, scope: "entered_target", host: value.host, port: value.port,
          kind: targetStatusKind(output, code, signal), host_key_fingerprint: value.fingerprint,
          ...(route.jump ? { jump_host: route.jump.host, jump_port: route.jump.port,
            jump_host_key_fingerprint: route.jump.fingerprint } : {}) }) });
  return (route.jump ? withJumpSocket(route.jump, route.target, options, run) : run())
    .finally(() => clearCredentials(raw));
}

function directTokenHash(authorization) {
  const token = BEARER.exec(authorization || "")?.[1];
  if (!token) throw new Error("AUTH_REQUIRED");
  return createHash("sha256").update(token).digest();
}

function directDimensions(cols, rows) {
  if (!Number.isSafeInteger(cols) || cols < 20 || cols > 400 ||
      !Number.isSafeInteger(rows) || rows < 5 || rows > 150) {
    throw new Error("INVALID_INPUT");
  }
  return { cols, rows };
}

function directSessionId(value, fields) {
  if (!exactFields(value, fields) || typeof value.session_id !== "string" ||
      !DIRECT_SESSION_ID.test(value.session_id)) throw new Error("INVALID_INPUT");
  return value.session_id;
}

function directBytes(data) {
  if (typeof data !== "string" || data.length < 4 || data.length > 5464 ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(data)) throw new Error("INVALID_INPUT");
  const result = Buffer.from(data, "base64");
  if (result.length < 1 || result.length > DIRECT_MAX_INPUT ||
      result.toString("base64") !== data) {
    result.fill(0);
    throw new Error("INVALID_INPUT");
  }
  return result;
}

class DirectTerminalSession {
  constructor(manager, id, ownerHash, dimensions) {
    this.manager = manager;
    this.id = id;
    this.ownerHash = ownerHash;
    this.dimensions = dimensions;
    this.createdAt = Date.now();
    this.expiresAt = this.createdAt + manager.lifetimeMs;
    this.events = [];
    this.nextSeq = 0;
    this.outputBytes = 0;
    this.pendingOutput = Buffer.alloc(8192);
    this.pendingBytes = 0;
    this.outputPaused = false;
    this.closed = false;
    this.reason = null;
    this.client = null;
    this.stream = null;
    this.jumpClient = null;
    this.jumpSocket = null;
    this.idleTimer = null;
    this.lifeTimer = null;
    this.retentionTimer = null;
  }

  async connectJump(jump, target) {
    const privateKey = jump.method === "private_key" ? Buffer.from(jump.private_key, "utf8") : null;
    try { this.jumpClient = this.manager.clientFactory(); }
    catch {
      privateKey?.fill(0);
      throw new Error("SSH_UNAVAILABLE");
    }
    return new Promise((resolve, reject) => {
      let settled = false, keyChanged = false, keyVerified = false, keyboardAnswered = false;
      const fail = (code) => {
        if (settled) { this.markClosed("SSH_DISCONNECTED"); return; }
        settled = true;
        clearTimeout(timer);
        privateKey?.fill(0);
        this.destroyTransport();
        reject(new Error(code));
      };
      const timer = setTimeout(() => fail("SSH_UNAVAILABLE"), this.manager.connectTimeoutMs);
      timer.unref?.();
      this.jumpClient.on("error", () => fail(keyChanged ? "HOST_KEY_CHANGED" :
        keyVerified ? "AUTH_FAILED" : "SSH_UNAVAILABLE"));
      this.jumpClient.on("close", () => fail(keyChanged ? "HOST_KEY_CHANGED" :
        keyVerified ? "AUTH_FAILED" : "SSH_UNAVAILABLE"));
      if (jump.method === "password") {
        this.jumpClient.on("keyboard-interactive", (_name, _instructions, _language, prompts, done) => {
          const accepted = !keyboardAnswered && Array.isArray(prompts) && prompts.length === 1 &&
            prompts[0]?.echo === false && passwordChallenge(prompts[0].prompt);
          if (accepted) keyboardAnswered = true;
          done(accepted ? [jump.password] : []);
        });
      }
      this.jumpClient.on("ready", () => {
        try {
          this.jumpClient.forwardOut("127.0.0.1", 0, target.host, target.port, (error, socket) => {
            if (settled) { socket?.destroy?.(); return; }
            if (error || !socket) { fail("SSH_UNAVAILABLE"); return; }
            this.jumpSocket = socket;
            settled = true;
            clearTimeout(timer);
            privateKey?.fill(0);
            resolve();
          });
        } catch { fail("SSH_UNAVAILABLE"); }
      });
      try {
        this.jumpClient.connect({ host: jump.host, port: jump.port, username: jump.username,
          readyTimeout: Math.min(this.manager.connectTimeoutMs, 10000),
          tryKeyboard: jump.method === "password",
          ...(jump.method === "password" ? { password: jump.password } :
            { privateKey, passphrase: jump.passphrase || undefined }),
          hostVerifier: (key) => {
            try {
              if (sameFingerprint(hostKey(key).fingerprint, jump.fingerprint)) {
                keyVerified = true;
                return true;
              }
            } catch { /* Malformed keys are never trusted. */ }
            keyChanged = true;
            return false;
          },
        });
      } catch { fail("SSH_UNAVAILABLE"); }
    });
  }

  async connect(value, jump = null) {
    if (jump) await this.connectJump(jump, value);
    if (this.closed) throw new Error("SSH_UNAVAILABLE");
    const privateKey = value.method === "private_key" ? Buffer.from(value.private_key, "utf8") : null;
    try { this.client = this.manager.clientFactory(); }
    catch {
      privateKey?.fill(0);
      throw new Error("SSH_UNAVAILABLE");
    }
    return new Promise((resolve, reject) => {
      let settled = false, keyChanged = false, keyVerified = false;
      let keyboardAnswered = false;
      const fail = (code) => {
        if (settled) { this.markClosed("SSH_DISCONNECTED"); return; }
        settled = true;
        clearTimeout(timer);
        privateKey?.fill(0);
        this.destroyTransport();
        reject(new Error(code));
      };
      const timer = setTimeout(() => fail("SSH_UNAVAILABLE"), this.manager.connectTimeoutMs);
      timer.unref?.();
      this.client.on("error", () => fail(keyChanged ? "HOST_KEY_CHANGED" :
        keyVerified ? "AUTH_FAILED" : "SSH_UNAVAILABLE"));
      this.client.on("close", () => fail(keyChanged ? "HOST_KEY_CHANGED" :
        keyVerified ? "AUTH_FAILED" : "SSH_UNAVAILABLE"));
      if (value.method === "password") {
        this.client.on("keyboard-interactive", (_name, _instructions, _language, prompts, done) => {
          const accepted = !keyboardAnswered && Array.isArray(prompts) && prompts.length === 1 &&
            prompts[0]?.echo === false && passwordChallenge(prompts[0].prompt);
          if (accepted) keyboardAnswered = true;
          done(accepted ? [value.password] : []);
        });
      }
      this.client.on("ready", () => {
        try {
          this.client.shell({ term: "xterm-256color", ...this.dimensions }, (error, stream) => {
            if (settled) { try { stream?.close?.(); } catch { /* Timed-out shell. */ } return; }
            if (error || !stream) { fail("SSH_UNAVAILABLE"); return; }
            this.stream = stream;
            stream.on("data", (chunk) => this.append(chunk));
            stream.stderr?.on("data", (chunk) => this.append(chunk));
            stream.on("error", () => this.markClosed("SSH_DISCONNECTED"));
            stream.on("close", () => this.markClosed("REMOTE_CLOSED"));
            settled = true;
            clearTimeout(timer);
            privateKey?.fill(0);
            this.touch();
            this.lifeTimer = setTimeout(() => this.markClosed("LIFETIME_LIMIT"),
              this.manager.lifetimeMs);
            this.lifeTimer.unref?.();
            resolve(this);
          });
        } catch { fail("SSH_UNAVAILABLE"); }
      });
      try {
        this.client.connect({ host: value.host, port: value.port,
          ...(this.jumpSocket ? { sock: this.jumpSocket } : {}), username: value.username,
          readyTimeout: Math.min(this.manager.connectTimeoutMs, 10000),
          tryKeyboard: value.method === "password",
          ...(value.method === "password" ? { password: value.password } :
            { privateKey, passphrase: value.passphrase || undefined }),
          hostVerifier: (key) => {
            try {
              if (sameFingerprint(hostKey(key).fingerprint, value.fingerprint)) {
                keyVerified = true;
                return true;
              }
            } catch { /* Malformed keys are never trusted. */ }
            keyChanged = true;
            return false;
          },
        });
      } catch { fail("SSH_UNAVAILABLE"); }
    });
  }

  touch() {
    if (this.closed) return;
    clearTimeout(this.idleTimer);
    this.idleTimer = setTimeout(() => this.markClosed("IDLE_TIMEOUT"), this.manager.idleMs);
    this.idleTimer.unref?.();
  }

  flushPending() {
    if (!this.pendingBytes) return;
    const piece = Buffer.from(this.pendingOutput.subarray(0, this.pendingBytes));
    this.pendingOutput.fill(0, 0, this.pendingBytes);
    this.pendingBytes = 0;
    this.events.push({ cursor: ++this.nextSeq, bytes: piece });
  }

  append(chunk) {
    if (this.closed) return;
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    if (this.outputBytes + bytes.length > DIRECT_MAX_OUTPUT) {
      this.markClosed("OUTPUT_LIMIT");
      return;
    }
    for (let offset = 0; offset < bytes.length;) {
      const count = Math.min(this.pendingOutput.length - this.pendingBytes, bytes.length - offset);
      bytes.copy(this.pendingOutput, this.pendingBytes, offset, offset + count);
      this.pendingBytes += count;
      this.outputBytes += count;
      offset += count;
      if (this.pendingBytes === this.pendingOutput.length) this.flushPending();
    }
    if (this.outputBytes >= 192 * 1024 && !this.outputPaused) {
      this.outputPaused = true;
      try { this.stream?.pause?.(); }
      catch { this.markClosed("SSH_DISCONNECTED"); }
    }
  }

  read(cursor) {
    this.flushPending();
    if (!Number.isSafeInteger(cursor) || cursor < 0 || cursor > this.nextSeq) {
      throw new Error("INVALID_INPUT");
    }
    if (this.events.length && cursor < this.events[0].cursor - 1 ||
        !this.events.length && cursor < this.nextSeq) {
      throw new Error("DIRECT_CURSOR_EXPIRED");
    }
    while (this.events.length && this.events[0].cursor <= cursor) {
      const event = this.events.shift();
      this.outputBytes -= event.bytes.length;
      event.bytes.fill(0);
    }
    if (this.outputPaused && this.outputBytes <= 64 * 1024 && !this.closed) {
      this.outputPaused = false;
      try { this.stream?.resume?.(); }
      catch { this.markClosed("SSH_DISCONNECTED"); }
    }
    let nextCursor = cursor;
    let responseBytes = 0;
    const events = [];
    for (const event of this.events) {
      if (responseBytes + event.bytes.length > DIRECT_RESPONSE_OUTPUT) break;
      responseBytes += event.bytes.length;
      nextCursor = event.cursor;
      events.push({ cursor: event.cursor, data: event.bytes.toString("base64") });
    }
    this.touch();
    const drained = nextCursor === this.nextSeq;
    return { events, next_cursor: nextCursor, closed: this.closed && drained,
      ...(this.closed && drained ? { reason: this.reason } : {}) };
  }

  input(data) {
    if (this.closed || !this.stream) throw new Error("DIRECT_SESSION_CLOSED");
    const bytes = directBytes(data);
    if (this.stream.writableLength + bytes.length > 32768) {
      bytes.fill(0);
      throw new Error("BUSY");
    }
    try {
      this.stream.write(bytes, (error) => {
        bytes.fill(0);
        if (error) this.markClosed("SSH_DISCONNECTED");
      });
    } catch {
      bytes.fill(0);
      this.markClosed("SSH_DISCONNECTED");
      throw new Error("DIRECT_SESSION_CLOSED");
    }
    this.touch();
    return { accepted: true };
  }

  resize(cols, rows) {
    if (this.closed || !this.stream) throw new Error("DIRECT_SESSION_CLOSED");
    directDimensions(cols, rows);
    try { this.stream.setWindow(rows, cols, 0, 0); }
    catch {
      this.markClosed("SSH_DISCONNECTED");
      throw new Error("DIRECT_SESSION_CLOSED");
    }
    this.touch();
    return { accepted: true };
  }

  destroyTransport() {
    try { this.stream?.close?.(); } catch { /* Already closed. */ }
    try { this.client?.end?.(); } catch { /* Continue cleanup. */ }
    try { this.client?.destroy?.(); } catch { /* A stalled socket must not retain credentials. */ }
    try { this.jumpSocket?.destroy?.(); } catch { /* The forwarded channel may already be closed. */ }
    try { this.jumpClient?.end?.(); } catch { /* Continue cleanup. */ }
    try { this.jumpClient?.destroy?.(); } catch { /* A stalled jump must not retain credentials. */ }
  }

  markClosed(reason) {
    if (this.closed) return;
    this.closed = true;
    this.reason = reason;
    clearTimeout(this.idleTimer);
    clearTimeout(this.lifeTimer);
    this.destroyTransport();
    this.retentionTimer = setTimeout(() => this.manager.remove(this.id),
      this.manager.closedRetentionMs);
    this.retentionTimer.unref?.();
  }

  dispose() {
    clearTimeout(this.idleTimer);
    clearTimeout(this.lifeTimer);
    clearTimeout(this.retentionTimer);
    this.closed = true;
    this.destroyTransport();
    for (const event of this.events) event.bytes.fill(0);
    this.events.length = 0;
    this.pendingOutput.fill(0);
    this.pendingBytes = 0;
    this.outputBytes = 0;
    this.outputPaused = false;
    this.ownerHash.fill(0);
  }
}

export class DirectTerminalSessions {
  constructor({ clientFactory = () => new Client(), connectTimeoutMs = 12000,
    idleMs = 5 * 60 * 1000, lifetimeMs = 30 * 60 * 1000,
    closedRetentionMs = 60 * 1000 } = {}) {
    this.clientFactory = clientFactory;
    this.connectTimeoutMs = connectTimeoutMs;
    this.idleMs = idleMs;
    this.lifetimeMs = lifetimeMs;
    this.closedRetentionMs = closedRetentionMs;
    this.sessions = new Map();
    this.pending = 0;
  }

  async open(raw, authorization) {
    let route, ownerHash, session, pending = false;
    try {
      const dimensionsProvided = Object.hasOwn(raw ?? {}, "cols") || Object.hasOwn(raw ?? {}, "rows");
      const jumpProvided = Object.hasOwn(raw ?? {}, "jump");
      if (!exactFields(raw, [...DIRECT_OPEN_FIELDS, ...(jumpProvided ? ["jump"] : []),
        ...(dimensionsProvided ? ["cols", "rows"] : [])])) {
        throw new Error("INVALID_INPUT");
      }
      route = validateTargetRouteStatus(Object.fromEntries([...DIRECT_OPEN_FIELDS,
        ...(jumpProvided ? ["jump"] : [])].map((key) => [key, raw[key]])));
      const target = route.target;
      const dimensions = directDimensions(dimensionsProvided ? raw.cols : 80,
        dimensionsProvided ? raw.rows : 24);
      ownerHash = directTokenHash(authorization);
      if (this.sessions.size + this.pending >= 4 ||
          [...this.sessions.values()].filter((live) =>
            timingSafeEqual(live.ownerHash, ownerHash)).length >= 2) throw new Error("BUSY");
      this.pending++;
      pending = true;
      const id = randomBytes(32).toString("base64url");
      session = new DirectTerminalSession(this, id, ownerHash, dimensions);
      await session.connect(target, route.jump);
      if (session.closed) throw new Error("SSH_UNAVAILABLE");
      this.sessions.set(id, session);
      ownerHash = null; // The live session owns the hash until close.
      return { session_id: id, next_cursor: 0,
        expires_at: Math.floor(session.expiresAt / 1000),
        host_key_fingerprint: target.fingerprint,
        ...(route.jump ? { jump_host_key_fingerprint: route.jump.fingerprint } : {}) };
    } catch (error) {
      session?.dispose();
      ownerHash?.fill(0);
      throw error;
    } finally {
      if (pending) this.pending--;
      clearCredentials(route?.target);
      clearCredentials(route?.jump);
    }
  }

  owned(id, authorization) {
    const session = this.sessions.get(id);
    const ownerHash = directTokenHash(authorization);
    const matches = session && timingSafeEqual(ownerHash, session.ownerHash);
    ownerHash.fill(0);
    if (!matches) throw new Error("DIRECT_SESSION_NOT_FOUND");
    return session;
  }

  remove(id) {
    const session = this.sessions.get(id);
    if (!session) return;
    this.sessions.delete(id);
    session.dispose();
  }

  closeOwned(authorization) {
    let ownerHash;
    try { ownerHash = directTokenHash(authorization); }
    catch { return; }
    for (const [id, session] of this.sessions) {
      if (timingSafeEqual(ownerHash, session.ownerHash)) this.remove(id);
    }
    ownerHash.fill(0);
  }

  operate(action, value, authorization) {
    const fields = action === "events" ? ["session_id", "cursor"] :
      action === "input" ? ["session_id", "data"] :
        action === "resize" ? ["session_id", "cols", "rows"] : ["session_id"];
    const id = directSessionId(value, fields);
    const session = this.owned(id, authorization);
    if (action === "events") return session.read(value.cursor);
    if (action === "input") return session.input(value.data);
    if (action === "resize") return session.resize(value.cols, value.rows);
    this.remove(id);
    return { closed: true };
  }
}

function probeTargetHubRoute(raw, endpoint, options = {}) {
  let route;
  try { route = validateTargetRouteStatus(raw); }
  catch (error) { clearCredentials(raw); throw error; }
  const run = (sock) => probeTargetReadOnly(route.target, { ...options, ...(sock ? { sock } : {}) },
    { command: HUB_ROUTE_COMMAND,
    input: JSON.stringify({ host: endpoint.host, port: endpoint.port }),
    failureCode: "ROUTE_UNAVAILABLE", parse: (output, code, signal) => {
      if (code !== 0 || signal) throw new Error("ROUTE_UNAVAILABLE");
      const match = /^SG_HUB_ROUTE_V1:(reachable|unreachable)\n?$/.exec(output.toString("utf8"));
      if (!match) throw new Error("ROUTE_UNAVAILABLE");
      return match[1];
    } });
  return (route.jump ? withJumpSocket(route.jump, route.target, options, run) : run())
    .finally(() => clearCredentials(raw));
}

export async function previewTargetInstall(raw, { status = probeTargetStatus,
  route = probeTargetHubRoute, clientFactory = () => new Client(),
  jumpClientFactory = clientFactory, timeoutMs = 20000 } = {}) {
  let selected;
  try { selected = validateTargetInstallPreview(raw); }
  catch (error) { clearCredentials(raw); throw error; }
  const target = Object.fromEntries(["host", "port", "username", "method", "fingerprint", "password",
    "private_key", "passphrase"].map((key) => [key, selected[key]]));
  if (selected.jump) target.jump = { ...selected.jump };
  const routeTarget = { ...target, ...(selected.jump ? { jump: { ...selected.jump } } : {}) };
  try {
    const inventory = await status(target, { clientFactory, jumpClientFactory, timeoutMs });
    if (!inventory || inventory.protocol !== 1 || inventory.scope !== "entered_target" ||
        inventory.host !== selected.host || inventory.port !== selected.port ||
        inventory.host_key_fingerprint !== selected.fingerprint ||
        (selected.jump && (inventory.jump_host !== selected.jump.host ||
          inventory.jump_port !== selected.jump.port ||
          inventory.jump_host_key_fingerprint !== selected.jump.fingerprint)) ||
        !["managed", "agent_only", "missing", "conflict", "unsupported", "unknown"].includes(inventory.kind)) {
      throw new Error("STATUS_UNAVAILABLE");
    }
    if (inventory.kind !== "missing") {
      return { protocol: 1, action: "install_preview", writes: false, scope: "entered_target",
        host: selected.host, port: selected.port, name: selected.name,
        hub_endpoint: selected.hub_endpoint, target_kind: inventory.kind,
        hub_route: "not_checked", preflight_passed: false,
        source_verification_required: true, reverify_required: true,
        host_key_fingerprint: selected.fingerprint,
        ...(selected.jump ? { jump_host: selected.jump.host, jump_port: selected.jump.port,
          jump_host_key_fingerprint: selected.jump.fingerprint } : {}) };
    }
    const hubRoute = await route(routeTarget, selected.hub_endpoint,
      { clientFactory, jumpClientFactory, timeoutMs: Math.min(timeoutMs, 12000) });
    if (!["reachable", "unreachable"].includes(hubRoute)) throw new Error("ROUTE_UNAVAILABLE");
    return { protocol: 1, action: "install_preview", writes: false, scope: "entered_target",
      host: selected.host, port: selected.port, name: selected.name,
      hub_endpoint: selected.hub_endpoint, target_kind: inventory.kind,
      hub_route: hubRoute, preflight_passed: hubRoute === "reachable",
      source_verification_required: true, reverify_required: true,
      host_key_fingerprint: selected.fingerprint,
      ...(selected.jump ? { jump_host: selected.jump.host, jump_port: selected.jump.port,
        jump_host_key_fingerprint: selected.jump.fingerprint } : {}) };
  } finally {
    clearCredentials(target); clearCredentials(routeTarget); clearCredentials(selected); clearCredentials(raw);
  }
}

export function issueGrant(raw, { clientFactory = () => new Client(), timeoutMs = 60000 } = {}) {
  const value = validateLogin(raw);
  return new Promise((resolve, reject) => {
    const client = clientFactory();
    const privateKey = value.method === "private_key" ? Buffer.from(value.private_key, "utf8") : null;
    let settled = false;
    let keyChanged = false;
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      client.end();
      privateKey?.fill(0);
      if (error) reject(error);
      else resolve(result);
    };
    const timer = setTimeout(() => finish(new Error("SSH_UNAVAILABLE")), timeoutMs);
    client.on("error", () => finish(new Error(keyChanged ? "HOST_KEY_CHANGED" : "AUTH_FAILED")));
    client.on("close", () => finish(new Error(keyChanged ? "HOST_KEY_CHANGED" : "AUTH_FAILED")));
    if (value.method === "password") {
      client.on("keyboard-interactive", (_name, _instructions, _language, prompts, done) => {
        const oneSecretPrompt = prompts.length === 1 && prompts[0].echo === false;
        done(oneSecretPrompt ? [value.password] : []);
      });
    }
    client.on("ready", () => {
      const command = value.username === "root" ? GRANT_COMMAND : "/usr/bin/sudo -n -- " + GRANT_COMMAND;
      client.exec(command, { pty: false }, (error, stream) => {
        if (settled) { stream?.close?.(); return; }
        if (error) { finish(new Error("GRANT_UNAVAILABLE")); return; }
        let output = Buffer.alloc(0);
        let tooLarge = false;
        let stderrBytes = 0;
        stream.stderr.on("data", (chunk) => {
          stderrBytes += chunk.length;
          if (stderrBytes > 1024) {
            tooLarge = true;
            stream.close?.();
            finish(new Error("GRANT_UNAVAILABLE"));
          }
        });
        stream.on("data", (chunk) => {
          if (tooLarge) return;
          if (output.length + chunk.length > MAX_OUTPUT) {
            tooLarge = true;
            stream.close?.();
            finish(new Error("GRANT_UNAVAILABLE"));
          } else output = Buffer.concat([output, chunk]);
        });
        stream.on("close", (code, signal) => {
          if (settled) return;
          if (tooLarge || code !== 0 || signal) { finish(new Error("GRANT_UNAVAILABLE")); return; }
          try {
            const grant = JSON.parse(output.toString("utf8"));
            if (!grant || Object.keys(grant).sort().join(",") !==
                "expires_at,grant,protocol,username" || grant.protocol !== 1 ||
                typeof grant.grant !== "string" || !GRANT.test(grant.grant) ||
                !Number.isSafeInteger(grant.expires_at) || grant.expires_at <= Date.now() / 1000 ||
                typeof grant.username !== "string" || !USERNAME.test(grant.username)) {
              throw new Error("Invalid grant");
            }
            finish(null, { protocol: 1, grant: grant.grant, expires_at: grant.expires_at });
          } catch { finish(new Error("GRANT_UNAVAILABLE")); }
        });
      });
    });
    try {
      client.connect({ host: TARGET, port: PORT, username: value.username,
        readyTimeout: Math.min(timeoutMs, 10000), tryKeyboard: value.method === "password",
        ...(value.method === "password" ? { password: value.password } :
          { privateKey, passphrase: value.passphrase || undefined }),
        hostVerifier: (key) => {
          try {
            const actual = hostKey(key).fingerprint;
            if (sameFingerprint(actual, value.fingerprint)) return true;
          } catch { /* Reject malformed host key. */ }
          keyChanged = true;
          return false;
        },
      });
    } catch { finish(new Error("SSH_UNAVAILABLE")); }
  });
}

export async function previewAmneziaSetup(raw, options = {}) {
  let selected;
  try {
    selected = validateAmneziaPreview(raw);
    const login = { ...selected.login };
    const exact = (login.username === "root" ? "" : "/usr/bin/sudo -n -- ") +
      AMNEZIA_PREVIEW_COMMAND + selected.target;
    return await executeFixedAmnezia(login, exact,
      (output) => amneziaIdentity(safeAmneziaPreview(output, selected.target), selected),
      { ...options, endpoint: selected.endpoint, jump: selected.jump });
  } finally {
    clearCredentials(selected?.login); clearCredentials(selected?.jump); clearCredentials(raw);
  }
}

function executeFixedAmnezia(login, exact, parse, { clientFactory = () => new Client(),
  timeoutMs = 60000, mutation = false, endpoint = null, jump = null,
  jumpClientFactory = clientFactory, sock = null } = {}) {
  validateLogin(login);
  if (jump) return withJumpSocket({ ...jump }, endpoint,
    { clientFactory, jumpClientFactory, timeoutMs }, (channel) => executeFixedAmnezia(
      login, exact, parse, { clientFactory, timeoutMs, mutation, endpoint, sock: channel }))
    .finally(() => clearCredentials(login));
  return new Promise((resolve, reject) => {
    const privateKey = login.method === "private_key" ? Buffer.from(login.private_key, "utf8") : null;
    let client;
    try { client = clientFactory(); }
    catch {
      privateKey?.fill(0); clearCredentials(login);
      reject(new Error("SSH_UNAVAILABLE")); return;
    }
    const output = Buffer.alloc(MAX_AMNEZIA_PREVIEW_OUTPUT);
    let bytes = 0;
    let settled = false;
    let keyChanged = false;
    let keyVerified = false;
    let authenticated = false;
    let commandStarted = false;
    let keyboardAnswered = false;
    let stream;
    const failure = () => commandStarted && mutation ? "SETUP_UNCERTAIN" :
      authenticated ? "SETUP_UNAVAILABLE" : keyVerified ? "AUTH_FAILED" : "SSH_UNAVAILABLE";
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { stream?.close?.(); } catch { /* The channel may already have closed. */ }
      try { client.end(); } catch { /* A broken SSH socket must not retain secrets. */ }
      if (error) try { client.destroy?.(); } catch { /* Best effort. */ }
      privateKey?.fill(0); output.fill(0); clearCredentials(login);
      if (error) reject(error); else resolve(result);
    };
    const timer = setTimeout(() => finish(new Error(failure())), timeoutMs);
    client.on("error", () => finish(new Error(keyChanged ? "HOST_KEY_CHANGED" : failure())));
    client.on("close", () => finish(new Error(keyChanged ? "HOST_KEY_CHANGED" : failure())));
    if (login.method === "password") {
      client.on("keyboard-interactive", (_name, _instructions, _language, prompts, done) => {
        const accepted = !keyboardAnswered && Array.isArray(prompts) && prompts.length === 1 &&
          prompts[0]?.echo === false && passwordChallenge(prompts[0].prompt);
        if (accepted) keyboardAnswered = true;
        done(accepted ? [login.password] : []);
      });
    }
    client.on("ready", () => {
      authenticated = true;
      try { client.exec(exact, { pty: false }, (error, channel) => {
        if (settled) { channel?.close?.(); return; }
        if (error || !channel) { finish(new Error("SETUP_UNAVAILABLE")); return; }
        stream = channel;
        commandStarted = true;
        let stderrBytes = 0;
        stream.stderr.on("data", (chunk) => {
          stderrBytes += Buffer.byteLength(chunk);
          if (stderrBytes > 1024) finish(new Error(failure()));
        });
        stream.on("data", (chunk) => {
          if (settled) return;
          const piece = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          if (bytes + piece.length > output.length) finish(new Error(failure()));
          else { piece.copy(output, bytes); bytes += piece.length; }
        });
        stream.on("error", () => finish(new Error(failure())));
        stream.on("close", (code, signal) => {
          if (settled) return;
          if (code !== 0 || signal) { finish(new Error(failure())); return; }
          try { finish(null, parse(output.subarray(0, bytes).toString("utf8"))); }
          catch { finish(new Error(failure())); }
        });
      }); } catch { finish(new Error("SETUP_UNAVAILABLE")); }
    });
    try {
      client.connect({ host: endpoint?.host ?? TARGET, port: endpoint?.port ?? PORT,
        ...(sock ? { sock } : {}),
        username: login.username,
        readyTimeout: Math.min(timeoutMs, 10000), tryKeyboard: login.method === "password",
        ...(login.method === "password" ? { password: login.password } :
          { privateKey, passphrase: login.passphrase || undefined }),
        hostVerifier: (key) => {
          try {
            if (sameFingerprint(hostKey(key).fingerprint, login.fingerprint)) {
              keyVerified = true; return true;
            }
          } catch { /* Reject malformed host key. */ }
          keyChanged = true; return false;
        },
      });
    } catch { finish(new Error("SSH_UNAVAILABLE")); }
  });
}

function amneziaLogin(selected) {
  return { ...selected.login };
}

function adminCommand(username, action, target, pins = null) {
  // Every interpolated byte is validated as an enum or lowercase SHA-256 hex.
  const prefix = "cd /opt/sovagrid-vpn && " +
    (username === "root" ? "" : "/usr/bin/sudo -n -- ") + AMNEZIA_ADMIN_COMMAND;
  if (action === "enroll-preview") return prefix + "enroll-preview " + target;
  if (action === "enroll") return prefix + "enroll " + target +
    " --confirm-container-id " + pins.container_id +
    " --confirm-image-id " + pins.image_id +
    " --confirm-config-sha256 " + pins.config_sha256 +
    " --confirm-table-sha256 " + pins.table_sha256;
  throw new Error("INVALID_INPUT");
}

async function enrollmentPreview(selected, options) {
  // adminCommand includes its own fixed sudo prefix after the fixed cd.
  const login = amneziaLogin(selected);
  return executeFixedAmnezia(login, adminCommand(login.username, "enroll-preview", selected.target),
    (raw) => amneziaIdentity(safeAmneziaEnrollmentPreview(raw, selected.target,
      login.fingerprint, selected.endpoint), selected),
    { ...options, endpoint: selected.endpoint, jump: selected.jump });
}

export async function previewAmneziaEnrollment(raw, options = {}) {
  let selected;
  try {
    selected = validateAmneziaPreview(raw);
    return await enrollmentPreview(selected, options);
  } finally {
    clearCredentials(selected?.login); clearCredentials(selected?.jump); clearCredentials(raw);
  }
}

function safeEnrollmentResult(raw, reviewed) {
  let value;
  try { value = JSON.parse(raw); } catch { throw new Error("SETUP_UNCERTAIN"); }
  if (!exactFields(value, ["target", "enrolled", "configured_clients"]) ||
      value.target !== reviewed.target || value.enrolled !== true ||
      value.configured_clients !== reviewed.configured_clients) throw new Error("SETUP_UNCERTAIN");
  return value;
}

export async function enrollAmneziaSetup(raw, { recheckAdmin = async () => {}, ...options } = {}) {
  let selected;
  try {
    selected = validateAmneziaEnrollment(raw);
    const fresh = await enrollmentPreview(selected, options);
    if ([...ENROLL_PREVIEW_FIELDS, ...amneziaReviewRouteFields(selected)]
      .some((key) => fresh[key] !== selected.reviewed[key])) {
      throw new Error("SETUP_CHANGED");
    }
    await recheckAdmin();
    const login = amneziaLogin(selected);
    await executeFixedAmnezia(login, adminCommand(login.username, "enroll", selected.target,
      selected.reviewed), (output) => safeEnrollmentResult(output, selected.reviewed),
    { ...options, timeoutMs: options.timeoutMs ?? 120000, mutation: true,
      endpoint: selected.endpoint, jump: selected.jump });
    const statusInput = setupReadInput(selected);
    let after;
    try { after = await previewAmneziaSetup(statusInput, options); }
    catch { throw new Error("SETUP_UNCERTAIN"); }
    finally { clearCredentials(statusInput); }
    if (!after.enrolled || after.container_id !== selected.reviewed.container_id ||
        !exactAmneziaIdentity(after, selected)) {
      throw new Error("SETUP_UNCERTAIN");
    }
    return amneziaIdentity({ protocol: 1, action: "enrolled", target: selected.target, enrolled: true,
      container_id: after.container_id, configured_clients: after.configured_clients,
      setup: after }, selected);
  } finally {
    clearCredentials(selected?.login); clearCredentials(selected?.jump); clearCredentials(raw);
  }
}

const SETUP_REVIEW_FIELDS = ["protocol", "target", "enrolled", "marker", "other_marker",
  "socket_active", "service_active", "installer_ready", "installed_current", "can_arm",
  "container_id", "configured_clients", "owned_clients"];

export function validateAmneziaSetupAction(raw, action) {
  const connectionFields = amneziaConnectionFields(raw);
  if (!["install", "arm"].includes(action) ||
      !exactFields(raw, [...connectionFields, "reviewed", "confirm"])) {
    throw new Error("INVALID_INPUT");
  }
  const selected = validateAmneziaPreview(Object.fromEntries(connectionFields
    .map((key) => [key, raw[key]])));
  const value = raw.reviewed;
  if (raw.confirm !== (action === "install" ? "INSTALL_AMNEZIA_BROKER" :
      AMNEZIA_CONFIRM[selected.target]) ||
      !exactFields(value, [...SETUP_REVIEW_FIELDS, ...amneziaReviewRouteFields(selected),
        ...(selected.endpoint ? ["host_key_fingerprint"] : [])]) ||
      !exactAmneziaIdentity(value, selected) ||
      value.protocol !== 1 || value.target !== selected.target || value.enrolled !== true ||
      !HEX_SHA.test(value.container_id) || !["absent", "valid", "unsafe"].includes(value.marker) ||
      !["absent", "valid", "unsafe"].includes(value.other_marker) ||
      ["socket_active", "service_active", "installer_ready", "installed_current", "can_arm"]
        .some((key) => typeof value[key] !== "boolean") ||
      !Number.isSafeInteger(value.configured_clients) || value.configured_clients < 0 ||
      value.configured_clients > 100000 || !Number.isSafeInteger(value.owned_clients) ||
      value.owned_clients < 0 || value.owned_clients > value.configured_clients ||
      (action === "install" && (!value.installer_ready || value.installed_current ||
        value.marker !== "absent" || value.other_marker !== "absent" ||
        value.socket_active || value.service_active)) ||
      (action === "arm" && (!value.can_arm || !value.installed_current ||
        value.marker !== "absent"))) {
    throw new Error("INVALID_INPUT");
  }
  return { ...selected, reviewed: value };
}

function setupReadInput(selected) {
  return { ...selected.login, target: selected.target, ...(selected.endpoint ?? {}),
    ...(selected.jump ? { host_key_blob: selected.host_key_blob, jump: { ...selected.jump } } : {}) };
}

async function setupPreview(selected, options) {
  const input = setupReadInput(selected);
  try { return await previewAmneziaSetup(input, options); }
  finally { clearCredentials(input); }
}

function sameSetupReview(current, reviewed, selected) {
  return [...SETUP_REVIEW_FIELDS, ...amneziaReviewRouteFields(selected),
    ...(selected.endpoint ? ["host_key_fingerprint"] : [])]
    .every((key) => current[key] === reviewed[key]);
}

function safeControlResult(raw, action, target) {
  let value;
  try { value = JSON.parse(raw); } catch { throw new Error("SETUP_UNCERTAIN"); }
  if (action === "install" && exactFields(value,
    ["action", "socket_active", "marker", "target_changed"]) &&
      value.action === "installed" && value.socket_active === false &&
      value.marker === "absent" && value.target_changed === false) return value;
  if (action === "arm" && exactFields(value,
    ["action", "socket_active", "marker", "selected_target", "target_changed"]) &&
      value.action === "armed" && value.socket_active === true &&
      value.marker === "valid" && value.selected_target === target &&
      value.target_changed === false) return value;
  throw new Error("SETUP_UNCERTAIN");
}

export async function mutateAmneziaSetup(raw, action,
  { recheckAdmin = async () => {}, ...options } = {}) {
  let selected;
  try {
    selected = validateAmneziaSetupAction(raw, action);
    const fresh = await setupPreview(selected, options);
    if (!sameSetupReview(fresh, selected.reviewed, selected)) throw new Error("SETUP_CHANGED");
    await recheckAdmin();
    const suffix = action === "install" ? "install" : "arm --target " + selected.target +
      " --confirm-container-id " + selected.reviewed.container_id +
      " --confirm-maintenance-window " + AMNEZIA_CONFIRM[selected.target];
    const login = amneziaLogin(selected);
    const exact = (login.username === "root" ? "" : "/usr/bin/sudo -n -- ") +
      AMNEZIA_CONTROL_COMMAND + suffix;
    await executeFixedAmnezia(login, exact,
      (output) => safeControlResult(output, action, selected.target),
      { ...options, timeoutMs: options.timeoutMs ?? 150000, mutation: true,
        endpoint: selected.endpoint, jump: selected.jump });
    let after;
    try { after = await setupPreview(selected, options); }
    catch { throw new Error("SETUP_UNCERTAIN"); }
    if (!exactAmneziaIdentity(after, selected) ||
        after.container_id !== selected.reviewed.container_id ||
        (action === "install" && !after.installed_current) ||
        (action === "arm" && (after.marker !== "valid" || !after.socket_active ||
          !after.enrolled))) {
      throw new Error("SETUP_UNCERTAIN");
    }
    return amneziaIdentity({ protocol: 1, action: action === "install" ? "installed" : "armed",
      target: selected.target, setup: after }, selected);
  } finally {
    clearCredentials(selected?.login); clearCredentials(selected?.jump); clearCredentials(raw);
  }
}

class WindowLimit {
  constructor(limit, seconds) {
    this.limit = limit;
    this.windowMs = seconds * 1000;
    this.entries = new Map();
  }
  take(ip) {
    const now = Date.now();
    for (const [key, record] of this.entries) {
      if (record.until <= now) this.entries.delete(key);
    }
    if (this.entries.size > 4096) {
      this.entries.delete(this.entries.keys().next().value);
    }
    const record = this.entries.get(ip);
    if (record && record.count >= this.limit && record.until > now) return false;
    this.entries.set(ip, { count: (record?.until > now ? record.count : 0) + 1,
      until: record?.until > now ? record.until : now + this.windowMs });
    return true;
  }
}

function json(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
    "Content-Length": Buffer.byteLength(body) });
  res.end(body);
}

async function body(req, maximum = MAX_BODY) {
  if (!/^application\/json(?:;\s*charset=utf-8)?$/i.test(req.headers["content-type"] || "")) {
    throw new Error("INVALID_INPUT");
  }
  const length = Number(req.headers["content-length"]);
  if (req.headers["content-length"] !== undefined &&
      (!Number.isSafeInteger(length) || length < 0 || length > maximum)) {
    throw new Error("INVALID_INPUT");
  }
  const chunks = [];
  let total = 0;
  let raw;
  try {
    for await (const chunk of req) {
      chunks.push(chunk);
      total += chunk.length;
      if (total > maximum) throw new Error("INVALID_INPUT");
    }
    raw = Buffer.concat(chunks);
    try { return JSON.parse(raw.toString("utf8")); }
    catch { throw new Error("INVALID_INPUT"); }
  }
  finally {
    raw?.fill(0);
    for (const chunk of chunks) chunk.fill(0);
  }
}

export function createHandler({ inspect = inspectHostKey, inspectTarget = inspectTargetHostKey,
  targetStatus = probeTargetStatus, login = issueGrant,
  preview = previewAmneziaSetup, enrollPreview = previewAmneziaEnrollment,
  enroll = enrollAmneziaSetup, vpnMutate = mutateAmneziaSetup,
  installPreview = previewTargetInstall,
  agent = proxyAgent, restore = proxyRestore, admin = requireUnrestrictedAdmin,
  directTerminals = new DirectTerminalSessions() } = {}) {
  const probes = new WindowLimit(20, 60);
  const reads = new WindowLimit(60, 60);
  const attempts = new WindowLimit(5, 60);
  const stages = new WindowLimit(5, 60);
  const wgStages = new WindowLimit(8, 60);
  const provisionStages = new WindowLimit(8, 60);
  const featureStages = new WindowLimit(8, 60);
  const terminalReads = new WindowLimit(360, 60);
  const terminalWrites = new WindowLimit(1200, 60);
  const restoreChunks = new WindowLimit(1200, 60);
  const restoreStages = new WindowLimit(16, 60);
  let active = 0;
  return async (req, res) => {
    if (req.method === "GET" && req.url === "/healthz") {
      json(res, 200, { ok: true });
      return;
    }
    const origin = req.headers.origin;
    const host = req.headers.host;
    const proto = req.headers["x-forwarded-proto"];
    const address = req.headers["x-sovagrid-client-ip"];
    const vpnAction = /^\/api\/v1\/browser-ssh\/vpn-setup\/(preview|enroll-preview|enroll|install|arm)$/.exec(req.url || "")?.[1];
    const isTargetProbe = req.url === "/api/v1/browser-ssh/target-host-key";
    const isTargetStatus = req.url === "/api/v1/browser-ssh/target-status";
    const isInstallPreview = req.url === "/api/v1/browser-ssh/target-install-preview";
    const agentAction = /^\/api\/v1\/browser-ssh\/agent\/(prepare|apply|resume|cleanup|interrupt|status|list)$/.exec(req.url || "")?.[1];
    const agentFeaturesAction = /^\/api\/v1\/browser-ssh\/agent-features\/(preview|apply)$/.exec(req.url || "")?.[1];
    const vpnSourceAction = /^\/api\/v1\/browser-ssh\/vpn-source\/(preview|apply|recover)$/.exec(req.url || "")?.[1];
    const wgControlAction = /^\/api\/v1\/browser-ssh\/wg-control\/(preview|apply|recover)$/.exec(req.url || "")?.[1];
    const provisionAction = /^\/api\/v1\/browser-ssh\/amnezia-provision\/(preview|apply|recover)$/.exec(req.url || "")?.[1];
    const directAction = /^\/api\/v1\/browser-ssh\/direct-terminal\/(open|events|input|resize|close)$/.exec(req.url || "")?.[1];
    const restoreAction = /^\/api\/v1\/browser-ssh\/restore\/(import-init|import-status|import-chunk|import-delete|prepare|status|list|inspect|preview|start|recover|retry)$/.exec(req.url || "")?.[1];
    const isAdminRoute = Boolean(vpnAction) || isTargetProbe || isTargetStatus || isInstallPreview ||
      Boolean(agentAction) || Boolean(agentFeaturesAction) || Boolean(vpnSourceAction) || Boolean(wgControlAction) ||
      Boolean(provisionAction) || Boolean(directAction) || Boolean(restoreAction);
    if (req.method !== "POST" || (!["/api/v1/browser-ssh/host-key", "/api/v1/browser-ssh/login",
        "/api/v1/browser-ssh/target-host-key", "/api/v1/browser-ssh/target-status",
        "/api/v1/browser-ssh/target-install-preview"].includes(req.url) && !agentAction && !agentFeaturesAction && !vpnAction && !vpnSourceAction && !wgControlAction && !provisionAction && !directAction && !restoreAction) ||
        typeof host !== "string" || !/^[-.A-Za-z0-9:[\]]+(?::[0-9]{1,5})?$/.test(host) ||
        !["http", "https"].includes(proto) || origin !== proto + "://" + host ||
        typeof address !== "string" || net.isIP(address) === 0 ||
        (isAdminRoute && proto !== "https" && !/^(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?$/.test(host))) {
      json(res, 404, { error: "NOT_FOUND" });
      return;
    }
    const isProbe = req.url === "/api/v1/browser-ssh/host-key" || isTargetProbe;
    const isAgentRead = ["status", "list", "interrupt"].includes(agentAction);
    if (!(restoreAction === "import-chunk" ? restoreChunks : restoreAction ?
          ["status", "list", "inspect", "preview", "import-status"].includes(restoreAction) ? reads : restoreStages :
          isProbe ? probes : directAction === "events" ? terminalReads :
          directAction && directAction !== "open" ? terminalWrites :
          agentFeaturesAction ? featureStages : provisionAction ? provisionStages : wgControlAction ? wgStages : vpnSourceAction ? stages : isAgentRead ||
          ["preview", "enroll-preview"].includes(vpnAction) ? reads : attempts)
      .take(address)) {
      json(res, 429, { error: "RATE_LIMIT" });
      return;
    }
    if (active >= 8) {
      json(res, 503, { error: "BUSY" });
      return;
    }
    active++;
    const bodyTimer = setTimeout(() => req.destroy(), restoreAction === "import-chunk" ? 300000 : 10000);
    try {
      if (isAdminRoute) await admin(req.headers.authorization);
      if (restoreAction) {
        let selected, binary = null;
        try {
          if (restoreAction === "import-chunk") {
            const metadata = req.headers["x-sovagrid-restore-meta"];
            if (typeof metadata !== "string" || metadata.length > 4096) throw new Error("INVALID_INPUT");
            try { selected = validateRestorePayload(restoreAction, JSON.parse(decodeURIComponent(metadata))); }
            catch { throw new Error("INVALID_INPUT"); }
            binary = await restoreBinaryBody(req, selected.length);
          } else selected = validateRestorePayload(restoreAction, await body(req, MAX_JUMP_BODY));
          clearTimeout(bodyTimer);
          await admin(req.headers.authorization);
          const token = BEARER.exec(req.headers.authorization || "")?.[1];
          if (!token) throw new Error("AUTH_REQUIRED");
          json(res, 200, await restore(restoreAction, selected, token, { binary }));
        } finally {
          clearCredentials(selected);
          if (binary) binary.fill(0);
        }
        return;
      }
      const value = await body(req, (isTargetStatus || isInstallPreview ||
        ["prepare", "resume"].includes(agentAction) || agentFeaturesAction || vpnSourceAction ||
        wgControlAction || provisionAction || vpnAction || directAction === "open") ?
        MAX_JUMP_BODY : MAX_BODY);
      clearTimeout(bodyTimer);
      try {
        if (directAction) {
          if (directAction === "open") {
            const opened = await directTerminals.open(value, req.headers.authorization);
            // The SSH handshake can take seconds. Recheck the role before returning
            // a live shell in case the administrator lost access meanwhile.
            await admin(req.headers.authorization);
            json(res, 200, opened);
          } else {
            json(res, 200, directTerminals.operate(directAction, value, req.headers.authorization));
          }
        } else if (agentAction || agentFeaturesAction || vpnSourceAction || wgControlAction || provisionAction) {
          const token = BEARER.exec(req.headers.authorization || "")?.[1];
          if (!token) throw new Error("AUTH_REQUIRED");
          const action = agentAction || (agentFeaturesAction ? `agent-features-${agentFeaturesAction}` : vpnSourceAction ? `vpn-source-${vpnSourceAction}` :
            wgControlAction ? `wg-control-${wgControlAction}` : `amnezia-provision-${provisionAction}`);
          const selected = validateAgentPayload(action, value);
          try { json(res, 200, await agent(action, selected, token)); }
          finally { clearCredentials(selected); }
        } else if (isTargetProbe) {
          const selected = validateTargetHostKey(value);
          try { json(res, 200, await inspectTarget(selected)); }
          finally { clearCredentials(selected); }
        } else if (isTargetStatus) {
          const route = validateTargetRouteStatus(value);
          const selected = { ...route.target, ...(route.jump ? { jump: route.jump } : {}) };
          try { json(res, 200, await targetStatus(selected)); }
          finally { clearCredentials(selected); }
        } else if (isInstallPreview) {
          json(res, 200, await installPreview(value));
        } else if (isProbe) {
          if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length) {
            throw new Error("INVALID_INPUT");
          }
          json(res, 200, await inspect());
        } else if (vpnAction === "preview") {
          json(res, 200, await preview(value));
        } else if (vpnAction === "enroll-preview") {
          json(res, 200, await enrollPreview(value));
        } else if (vpnAction === "enroll") {
          json(res, 200, await enroll(value,
            { recheckAdmin: () => admin(req.headers.authorization) }));
        } else if (vpnAction === "install" || vpnAction === "arm") {
          json(res, 200, await vpnMutate(value, vpnAction,
            { recheckAdmin: () => admin(req.headers.authorization) }));
        } else {
          json(res, 200, await login(value));
        }
      } finally {
        clearCredentials(value);
      }
    } catch (error) {
      if (directAction && ["AUTH_REQUIRED", "ADMIN_FORBIDDEN", "HUB_UNAVAILABLE"].includes(error?.message)) {
        directTerminals.closeOwned(req.headers.authorization);
      }
      if (res.destroyed) return;
      const code = ["INVALID_INPUT", "SSH_UNAVAILABLE", "HOST_KEY_CHANGED", "AUTH_FAILED",
        "GRANT_UNAVAILABLE", "AUTH_REQUIRED", "ADMIN_FORBIDDEN", "HUB_UNAVAILABLE",
        "SETUP_UNAVAILABLE", "SETUP_CHANGED", "SETUP_UNCERTAIN", "STATUS_UNAVAILABLE",
        "ROUTE_UNAVAILABLE", "UNSUPPORTED_AUTH_METHOD", "DIRECT_SESSION_NOT_FOUND",
        "DIRECT_SESSION_CLOSED", "DIRECT_CURSOR_EXPIRED",
        ...AGENT_ERRORS, ...RESTORE_ERRORS]
        .includes(error?.message) ? error.message : "SSH_UNAVAILABLE";
      const status = code === "INVALID_INPUT" || code.startsWith("INVALID_") &&
        code !== "INVALID_JOURNAL" ? 400 :
        ["HOST_KEY_CHANGED", "HOST_KEY_MISMATCH", "DIRECT_SESSION_CLOSED", "DIRECT_CURSOR_EXPIRED",
          "SETUP_CHANGED", "STALE_REVISION", "RESUME_REQUIRED",
          "RECOVERY_REQUIRED", "ALREADY_ACTIVE", "TARGET_CHANGED", "BUSY", "SOURCE_CHANGED",
          "STATE_CONFLICT", "OWNERSHIP_CONFLICT", "STALE_PREVIEW", "PREVIEW_STALE",
          "ALREADY_INSTALLED", "CONTAINER_EXISTS", "UDP_PORT_BUSY", "SOURCE_BUSY", "CONTROL_ACTIVE",
          "INSTALLATION_DRIFT",
          "STAGE_CLEANUP_REQUIRED", "UNSAFE_LOCK", "SOURCE_INCOMPLETE", "TARGET_CHANGED",
          "RESTORE_RESPONSE_UNCERTAIN"].includes(code) ? 409 :
        ["NOT_FOUND", "DIRECT_SESSION_NOT_FOUND"].includes(code) ? 404 :
        ["UNSUPPORTED_AUTH_METHOD", "ROOT_REQUIRED", "SOURCE_NOT_PREPARED", "SOURCE_UNTRUSTED",
          "UNSUPPORTED_PLATFORM", "TUN_UNAVAILABLE", "MANUAL_RECOVERY_REQUIRED",
          "AGENT_UNAVAILABLE", "DEPENDENCIES_UNAVAILABLE", "AGENT_NOT_ENROLLED", "AGENT_UPDATE_REQUIRED"].includes(code) ? 422 :
        ["AUTH_FAILED", "AUTH_REQUIRED"].includes(code) ? 401 :
          code === "ADMIN_FORBIDDEN" ? 403 : 503;
      json(res, status, error?.requestId && UUID.test(error.requestId) ?
        { error: code, request_id: error.requestId } : { error: code });
    } finally { clearTimeout(bodyTimer); active--; }
  };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const server = http.createServer(createHandler());
  server.headersTimeout = 10000;
  server.requestTimeout = 300000;
  server.maxConnections = 32;
  server.listen(8768, "0.0.0.0");
}
