#!/usr/bin/env python3
"""Allow or deny for one source NIC, one dest NIC, one protocol, one port.

Looks up the port groups those NICs belong to, lists only the ACLs on those
groups, and reads the logical flows for the winning ACL on each side.
Does not list the Logical_Flow table.

Standalone. Stdlib only. Does not import verify_policy_ovn.py.
Copy it to any Prism Central VM and run it there. A follower copies this
file to the leader over the cluster SSH key and prints the leader output.

  python3 verify_nic_ovn.py --src <nic-uuid> --dst <nic-uuid> --port 22 --proto tcp
  python3 verify_nic_ovn.py --dst <nic-uuid>
  python3 verify_nic_ovn.py --self-test

--proto is tcp, udp, or icmp. --port is the destination port, or the ICMP
type. Both NICs are virtual_nic UUIDs. With only --dst (or only --src), no
traffic verdict is attempted: the script prints that NIC's current MAC/IP
and every incoming and outgoing ACL on its port sets.

Stdout starts with the current source and destination NIC MAC/IP addresses
and the OVN address sets that contain those addresses. It then lists every
source from-lport ACL and every destination to-lport ACL, highest priority
first. --no-all-acls suppresses those full lists.

One verdict block follows per address family the NICs actually have, IPv4
then IPv6. Each block starts with a traffic line, then the winning outgoing
ACL and the winning incoming ACL. The last line of the block is verdict:
allow or verdict: deny. An enforce drop denies. A monitor drop does not.

A human-readable ACL table is printed at the bottom. The actual source and
destination NIC IPs are printed immediately before it. It resolves port-set
UUIDs to their IDF names and address-set UUIDs to their current IPs/CIDRs,
and shows priority, action, protocol/ports, and full IPv4 or IPv6 source and
destination addresses. The raw JSON above it is unchanged for scripting.

The Northbound JSON carries acl, priority, direction, action, label, match,
port_set, effect, family, and ovs_host. ovs_host is the chassis hostname
for that NIC. The Southbound JSON carries stage, sb_priority, cookie,
cookie_hex, and actions. cookie is the OpenFlow cookie in decimal.
cookie_hex is the same value as ovs-ofctl prints it. A stateful ACL has
two cookies. actions is the logical-flow text: reg8[16] = 1 is allow,
reg8[17] = 1 is drop, reg8[18] = 1 is reject.

One ovn-nbctl process reads the port groups and their ACLs. One ovn-sbctl
process reads the winning flows and the port bindings used for ovs_host.

On CMSP, AtlasClient on the PC supplies each port set's generated IPv4 and
IPv6 address set. On SMSP that same call runs inside the flow-cluster atlas
pod, port sets and NIC addresses are read from the flow-cluster IDF, and
OVN is reached with the flow kubeconfig. An all-zero generated UUID is not
an address set. IPv4 uses the IPv4 UUID; IPv6 uses the IPv6 UUID.

A NIC can be named by policy without being in a port group: an IP address
group is an OVN address set. The NIC's IPv4/IPv6 addresses are matched
against the Address_Set table, and every address set containing an address
is used as a peer. A NIC that has no port group and no address set is not
automatically remote. A UUID that is an atlas_port, a malformed UUID, or
two endpoints that cannot be resolved is an error, not an allow.
"""

import csv
import io
import ipaddress
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import threading

ZERO = "00000000-0000-0000-0000-000000000000"
ACL_PRIORITY_OFFSET = 1000
SB_ACL_PRI_OFFSET = 1000
SB_STAGE = {
    "from-lport": "ls_in_acl_eval",
    "to-lport": "ls_out_acl_eval",
}
APPLY_PRIORITY = {
    "qs_intra_deny": 97,
    "qs_default_deny": 95,
    "qf_intra_deny": 92,
    "qf_allow": 90,
    "qf_default_deny": 80,
    "ss_intra_deny": 77,
    "ss_intra_allow": 75,
    "ss_intra_default_deny": 74,
    "ss_allow": 73,
    "ss_default_allow": 72,
    "ss_default_deny": 71,
    "isolation_drop": 65,
    "app_intra_deny": 60,
    "app_intra_allow": 55,
    "app_intra_default_deny": 52,
    "app_allow": 50,
    "app_default_allow": 47,
    "app_default_deny": 45,
    "isolation_allow_rest": 5,
}
MONITOR_PRIORITY = {
    "qf_intra_allow": 40,
    "qf_allow": 38,
    "qf_default_allow": 35,
    "ss_intra_deny": 33,
    "ss_intra_allow": 31,
    "ss_intra_default_deny": 30,
    "ss_allow": 29,
    "ss_default_allow": 27,
    "isolation_allow": 23,
    "app_intra_deny": 21,
    "app_intra_allow": 19,
    "app_intra_default_deny": 18,
    "app_allow": 17,
    "app_default_allow": 15,
}
SYSTEM_PRIORITY = {
    "dhcp": 31500,
    "ipfix_allow": 500,
    "nat_external_allow": 1000,
    "nat_external_drop": 100,
}
LOG = logging.getLogger("verify_nic_ovn")
UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
OWNER_IN = re.compile(r"outport == @port_group_([A-Za-z0-9_]+)")
OWNER_OUT = re.compile(r"inport == @port_group_([A-Za-z0-9_]+)")
PEER_SRC = re.compile(
    r"ip[46]\.src == (?:@port_group_|@address_set_|\$address_set_)"
    r"([A-Za-z0-9_]+)")
PEER_DST = re.compile(
    r"ip[46]\.dst == (?:@port_group_|@address_set_|\$address_set_)"
    r"([A-Za-z0-9_]+)")
MATCH_SIDE_RE = re.compile(
    r"ip[46]?\.(src|dst)\s*==\s*(\{[^{}]*\}|[^\s&)]+)", re.I)
IPV4_RE = re.compile(r"(?:[0-9]+\.){3}[0-9]+")
LEADER_YES_RE = re.compile(r"Currently leader(?:\s*\(Y/N\))?:\s*Yes")
PRISM_LEADER_PATHS = (
    "/appliance/logical/leaders/prism_monitor",
    "/appliance/logical/pyleaders/prism_monitor",
)
IDF_ENTITIES = ("atlas_port_set", "port_set")
IDF_BINS = (
    "/home/docker/msp_controller/bootstrap/msp_tools/cmsp-scripts/idfcli",
    "/home/nutanix/bin/idfcli",
    "/usr/local/nutanix/bin/idfcli",
    "idfcli",
)

AS_MAP_PY = r"""
import json, sys, uuid
try:
  import gflags
  gflags.FLAGS(sys.argv[:1], known_only=True)
except Exception:
  pass
from util.sl_bufs.net.rpc_pb2 import RpcRequestContext
from atlas.atlas_interface_pb2 import PortSetAddressSetMapGetArg
from atlas.client.client import AtlasClient
from util.misc.protobuf import pb2json, reformat_proto
uuids = json.loads('''__UUIDS__''')
ctx = RpcRequestContext()
ctx.should_authorize = False
client = AtlasClient()
out = {}
step = 400
for start in range(0, len(uuids), step):
  arg = PortSetAddressSetMapGetArg()
  for uid in uuids[start:start + step]:
    arg.port_set_uuid_list.append(uuid.UUID(str(uid)).bytes)
  ret = client.PortSetAddressSetMapGet(arg, request_context=ctx)
  payload = pb2json(reformat_proto(ret), b64_bytes=False, convert_enum_to_str=True)
  for row in payload.get("port_set_address_set_map_list") or []:
    out[str(row.get("uuid") or "").lower()] = {
      "ipv4": str(row.get("generated_ipv4_address_set_uuid") or "").lower(),
      "ipv6": str(row.get("generated_ipv6_address_set_uuid") or "").lower(),
    }
sys.stdout.write(json.dumps(out, separators=(",", ":")))
"""


def _role_by_priority():
    found = {}
    for role, value in APPLY_PRIORITY.items():
        found[value + ACL_PRIORITY_OFFSET] = role
    for role, value in MONITOR_PRIORITY.items():
        found.setdefault(value + ACL_PRIORITY_OFFSET, "monitor_%s" % role)
    found[APPLY_PRIORITY["isolation_drop"] + ACL_PRIORITY_OFFSET - 1] = "isolation_drop_l2"
    found[APPLY_PRIORITY["isolation_allow_rest"] + ACL_PRIORITY_OFFSET - 1] = (
        "isolation_allow_rest_l2")
    for role, value in SYSTEM_PRIORITY.items():
        found[value] = role
    return found


ROLE_BY_PRIORITY = _role_by_priority()


def setup_logging():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S")


def _which(*paths):
    for path in paths:
        if path and os.path.exists(path) and os.access(path, os.X_OK):
            return path
    return paths[-1] if paths else ""


def _run(argv, timeout, input_text=None):
    kw = {
        "check": False,
        "timeout": max(5, int(timeout)),
        "text": True,
        "capture_output": True,
    }
    if input_text is None:
        kw["stdin"] = subprocess.DEVNULL
    else:
        kw["input"] = input_text
    try:
        proc = subprocess.run(argv, **kw)
    except subprocess.TimeoutExpired:
        return -1, "", "timed out after %ss" % timeout
    except Exception as err:
        return -1, "", str(err)
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def _bash(cmd, timeout=30):
    return _run(
        ["bash", "-lc", "source /etc/profile >/dev/null 2>&1; %s" % cmd], timeout)


def _json_loads(text):
    text = (text or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        pass
    start, end = text.find("{"), text.rfind("}")
    if start >= 0 and end > start:
        try:
            return json.loads(text[start:end + 1])
        except Exception:
            return None
    return None


def _prio_num(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return -1


def _zk_bin(name):
    for path in (
            "/home/nutanix/cluster/bin/%s" % name,
            "/usr/local/nutanix/cluster/bin/%s" % name):
        if os.path.exists(path) and os.access(path, os.X_OK):
            return path
    return ""


def _local_ips():
    _rc, out, _err = _bash(
        "hostname -I 2>/dev/null; hostname -i 2>/dev/null; "
        "ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1")
    return [token for token in re.split(r"[\s,/]+", out or "") if IPV4_RE.fullmatch(token)]


def _leader_ip():
    zkcat = _zk_bin("zkcat")
    if not zkcat:
        return ""
    zkls = _zk_bin("zkls")
    for path in PRISM_LEADER_PATHS:
        children = []
        if zkls:
            _rc, stdout, _err = _run([zkls, path], 20)
            children = [line.strip() for line in (stdout or "").splitlines() if line.strip()]
        targets = ["%s/%s" % (path, child) for child in children] + [path]
        for target in targets:
            _rc, stdout, _err = _run([zkcat, target], 20)
            text = (stdout or "").replace("\x00", "")
            for line in text.splitlines():
                if LEADER_YES_RE.search(line):
                    match = IPV4_RE.search(line)
                    if match:
                        return match.group(0)
    return ""


def maybe_forward(argv):
    """On a follower PCVM, run this file on the Prism Central leader."""
    if os.environ.get("PC_LEADER_LOCAL") == "1":
        return
    leader = _leader_ip()
    if not leader or leader in _local_ips():
        return
    remote = "/tmp/policy_ovn_e2e"
    ssh_base = [
        "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20",
        "-o", "StrictHostKeyChecking=no", "nutanix@%s" % leader]
    LOG.info("PC follower: running on Prism Central leader %s", leader)
    rc, _out, err = _run(ssh_base + ["mkdir -p %s" % remote], 30)
    if rc != 0:
        raise SystemExit((err or "ssh to leader failed")[:400])
    with open(os.path.abspath(__file__), "rb") as handle:
        body = handle.read()
    dest_name = os.path.basename(__file__)
    dest = "%s/%s" % (remote, dest_name)
    rc, _out, err = _run(
        ssh_base + ["cat > %s && chmod 755 %s" % (dest, dest)],
        30, input_text=body.decode("utf-8"))
    if rc != 0:
        raise SystemExit((err or "copy to leader failed")[:400])
    quoted = " ".join("'%s'" % arg.replace("'", "'\\''") for arg in argv)
    proc = subprocess.Popen(
        ssh_base + [
            "cd %s && env PC_LEADER_LOCAL=1 PYTHONUNBUFFERED=1 "
            "python3 -u %s %s" % (remote, dest_name, quoted)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        for line in proc.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
    finally:
        rc = proc.wait(timeout=1800)
    raise SystemExit(rc if rc >= 0 else 1)


def detect_platform():
    info = {"platform": "cmsp", "smsp_cluster_uuid": ""}
    _rc, out, err = _bash("mspctl cluster get flow --verbose", 45)
    parsed = _json_loads(out)
    uid = ""
    if isinstance(parsed, dict):
        uid = str(
            parsed.get("ClusterUUID") or parsed.get("cluster_uuid") or
            parsed.get("uuid") or "")
    if not uid:
        match = re.search(
            r"ClusterUUID['\"]?\s*[:=]\s*['\"]?([0-9a-fA-F-]{36})",
            "%s\n%s" % (out, err), re.I)
        uid = match.group(1) if match else ""
    if uid:
        info["platform"] = "smsp"
        info["smsp_cluster_uuid"] = uid
        LOG.info("Detected SMSP uuid=%s", uid)
    else:
        LOG.info("Detected CMSP")
    return info


def _kubectl_bin():
    return _which(
        "/usr/bin/kubectl", "/usr/local/bin/kubectl",
        "/home/nutanix/bin/kubectl", "kubectl")


def _kubectl_prefix(kubeconfig=""):
    """kubectl for this process. A flow kubeconfig is used as given.

    The local probe is only for the PC's own cluster. SMSP passes the flow
    kubeconfig, so that path does not try sudo against the PC.
    """
    kubectl = _kubectl_bin()
    if kubeconfig:
        return [kubectl, "--kubeconfig", kubeconfig]
    prefix = [kubectl]
    rc, _out, _err = _run(prefix + ["get", "ns"], 15)
    if rc != 0:
        prefix = ["sudo", "-n", kubectl]
    return list(prefix)


def _kubectl(extra, timeout, kubeconfig="", input_text=None):
    return _run(
        _kubectl_prefix(kubeconfig) + list(extra), timeout, input_text=input_text)


def _flow_kubeconfig(dest_dir):
    _rc, out, err = _bash("mspctl cluster kubeconfig flow", 45)
    text = out or ""
    yaml_text = ""
    for marker in ("apiVersion:", "kind: Config", "clusters:"):
        idx = text.find(marker)
        if idx >= 0:
            yaml_text = text[idx:].strip() + "\n"
            break
    if not yaml_text:
        return "", (err or out or "mspctl cluster kubeconfig flow failed")[:400]
    os.makedirs(dest_dir, exist_ok=True)
    path = os.path.join(dest_dir, ".flow.kubeconfig")
    with open(path, "w") as handle:
        handle.write(yaml_text)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass
    return path, ""


def _find_pod(app, preferred, namespace="", kubeconfig=""):
    ns_flag = ["-n", namespace] if namespace else ["-A"]
    rc, stdout, stderr = _kubectl(
        ["get", "pods"] + ns_flag + [
            "-o",
            "jsonpath={range .items[*]}{.metadata.namespace}{\"\\t\"}"
            "{.metadata.name}{\"\\t\"}{.status.phase}{\"\\t\"}"
            "{.metadata.labels.app}{\"\\n\"}{end}"],
        45, kubeconfig=kubeconfig)
    if rc != 0:
        return "", "", (stderr or stdout or "kubectl get pods failed")[:400]
    matches = []
    for line in (stdout or "").splitlines():
        parts = line.split("\t")
        if len(parts) < 3 or parts[2].strip() != "Running":
            continue
        ns, name = parts[0].strip(), parts[1].strip()
        label = parts[3].strip() if len(parts) > 3 else ""
        if name == preferred or label == app or name.startswith(app + "-"):
            matches.append((ns, name))
    if not matches:
        return "", "", "no Running pod %s" % preferred
    for ns, name in matches:
        if name == preferred:
            return ns, name, ""
    for ns, name in matches:
        if name.endswith("-0"):
            return ns, name, ""
    return matches[0][0], matches[0][1], ""


def _pod_bin(kubeconfig, ns, pod, inner):
    rc, out, _err = _kubectl(
        ["exec", "-n", ns, pod, "--", "bash", "-lc", inner],
        30, kubeconfig=kubeconfig)
    for line in (out or "").strip().splitlines():
        cand = line.strip()
        if cand:
            return cand
    return ""


def _ovn_ctl(info, which, args, timeout):
    tool = "ovn-%sctl" % which
    db = "ovnnb" if which == "nb" else "ovnsb"
    base = ["--db=unix:/var/run/ovn/%s_db.sock" % db,
            "--format=csv", "--data=bare", "--no-heading"]
    if os.path.exists("/var/run/ovn/%s_db.sock" % db):
        rc, out, err = _run([tool] + base + list(args), timeout)
    else:
        kubeconfig = ""
        if info.get("platform") == "smsp":
            kubeconfig, err = _flow_kubeconfig("/tmp/policy_ovn_kube")
            if not kubeconfig:
                raise SystemExit(err or "mspctl kubeconfig failed")
        ns, pod, err = _find_pod("anc-ovn", "anc-ovn-0", kubeconfig=kubeconfig)
        if not pod:
            raise SystemExit(err or "anc-ovn pod not found")
        cmd = ["exec", "-n", ns, pod, "-c", "anc-ovn", "--", tool] + base + list(args)
        rc, out, err = _kubectl(cmd, timeout, kubeconfig=kubeconfig)
        if rc != 0:
            cmd = ["exec", "-n", ns, pod, "--", tool] + base + list(args)
            rc, out, err = _kubectl(cmd, timeout, kubeconfig=kubeconfig)
    if rc != 0:
        raise SystemExit((err or out or "%s failed" % tool)[:400])
    return rc, out, err


def ovn_commands(info, which, commands, timeout):
    """Several ovn-*ctl commands in one process, separated by --."""
    args = []
    for index, command in enumerate(commands):
        if index:
            args.append("--")
        args.extend(command)
    return _ovn_ctl(info, which, args, timeout)


def port_group_token(uid):
    return "port_group_%s" % str(uid or "").strip().lower().replace("-", "_")


def pg_uuid(token):
    text = str(token or "").strip().strip('"').lstrip("@$")
    for prefix in ("port_group_", "address_set_"):
        if text.startswith(prefix):
            text = text[len(prefix):]
            break
    return text.replace("_", "-").lower()


def acl_hint(acl_uuid):
    text = str(acl_uuid or "").strip().lower()
    group = text.split("-", 1)[0]
    if len(group) != 8 or not UUID_RE.fullmatch(text):
        return ""
    return group


def flow_cookie(flow_uuid):
    text = str(flow_uuid or "").strip().lower()
    group = text.split("-", 1)[0]
    if len(group) != 8 or not UUID_RE.fullmatch(text):
        return 0
    return int(group, 16)


def cookie_hex(cookies):
    return ["0x%08x" % int(value) for value in cookies or []]


def as_str_list(value):
    out = []
    if value is None or value == "":
        return out
    if isinstance(value, list):
        for item in value:
            out.extend(as_str_list(item))
        return out
    if isinstance(value, dict):
        if "value_list" in value:
            return as_str_list(value.get("value_list"))
        for key in ("value", "str_value"):
            if value.get(key) not in (None, ""):
                return as_str_list(value.get(key))
        return out
    text = str(value).strip()
    if text:
        out.append(text)
    return out


def idf_json_value(value):
    if value is None or not isinstance(value, dict):
        return value
    if "str_list" in value:
        inner = value.get("str_list") or {}
        if isinstance(inner, dict):
            return as_str_list(inner.get("value_list"))
        return as_str_list(inner)
    if "str_value" in value:
        return str(value.get("str_value") or "")
    return value


def flatten_idf_entity(ent):
    if not isinstance(ent, dict):
        return None
    attrs = {}
    guid = ent.get("entity_guid") or {}
    if isinstance(guid, dict):
        uid = str(guid.get("entity_id") or "").strip()
        if uid:
            attrs["uuid"] = uid
    adm = ent.get("attribute_data_map")
    items = adm if isinstance(adm, list) else []
    if isinstance(adm, dict):
        items = [{"name": key, "value": val} for key, val in adm.items()]
    for item in items:
        if not isinstance(item, dict):
            continue
        name = item.get("name") or ""
        if not name or name == "__zprotobuf__":
            continue
        attrs[name] = idf_json_value(item.get("value"))
    return attrs or None


def _nic_list(row):
    for key in ("virtual_nic_uuid_list", "vnic_uuid_list", "virtual_nic_uuids"):
        raw = row.get(key) if isinstance(row, dict) else None
        if raw:
            return [str(item).strip().lower() for item in as_str_list(raw)]
    return []


def index_idf_port_sets(rows):
    out = {}
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        uid = str(row.get("uuid") or "").strip().lower()
        if not UUID_RE.fullmatch(uid):
            continue
        nics = _nic_list(row)
        prev = out.get(uid)
        if prev is None:
            out[uid] = {"uuid": uid, "name": str(row.get("name") or ""), "nics": nics}
            continue
        for nic in nics:
            if nic not in prev["nics"]:
                prev["nics"].append(nic)
    return out


def parse_idf_stdout(text):
    payload = _json_loads(text)
    ents = []
    if isinstance(payload, dict):
        raw = payload.get("entity") or payload.get("entities") or []
        ents = raw if isinstance(raw, list) else [raw]
    elif isinstance(payload, list):
        ents = payload
    return index_idf_port_sets([flatten_idf_entity(ent) for ent in ents])


def idfcli_bin():
    return _which(*IDF_BINS)


def fetch_idf_port_sets(info, timeout):
    errors = []
    if (info or {}).get("platform") == "smsp":
        found, detail = _fetch_idf_smsp(info, timeout)
        if found:
            return found
        if detail:
            errors.append(detail)
    binary = idfcli_bin()
    for entity in IDF_ENTITIES:
        argv = [binary, "get", "entity", "-e", entity, "--all", "-o", "json"]
        _rc, out, err = _run(argv, timeout)
        found = parse_idf_stdout(out)
        if found:
            LOG.info("idfcli %s count=%s", entity, len(found))
            return found
        errors.append((err or out or "empty")[:200])
    raise SystemExit("idfcli port_set returned no entities\n" + "\n".join(errors))


def _idf_inner(entity, key=""):
    """idfcli argv inside a flow pod. key limits the get to one entity."""
    select = "-e %s --all" % entity
    if key:
        select = "-e %s -k %s" % (entity, key)
    bins = (
        "idfcli",
        "/usr/local/nutanix/bin/idfcli",
        "/home/nutanix/bin/idfcli",
    )
    return " || ".join("%s get entity %s -o json" % (binary, select) for binary in bins)


def _smsp_idf_pod(kubeconfig):
    """Atlas port sets live in the flow-cluster IDF, often beside atlas."""
    found_pod = ("", "", "no pod")
    for app, preferred in (
            ("atlas", "atlas-0"), ("insights", "insights-0"), ("idf", "idf-0")):
        ns, pod, err = _find_pod(app, preferred, "ntnx-flow", kubeconfig)
        if not pod:
            ns, pod, err = _find_pod(app, preferred, "", kubeconfig)
        if pod:
            return ns, pod, ""
        found_pod = (ns, pod, err)
    return found_pod


def _fetch_idf_smsp(info, timeout):
    tmp = tempfile.mkdtemp(prefix="nic_ovn_kube_")
    kubeconfig = ""
    try:
        kubeconfig, kube_err = _flow_kubeconfig(tmp)
        if not kubeconfig:
            return {}, kube_err or "smsp kubeconfig failed"
        ns, pod, err = _smsp_idf_pod(kubeconfig)
        if not pod:
            return {}, err or "smsp idf pod missing"
        last = "empty"
        for entity in IDF_ENTITIES:
            _rc, out, err = _kubectl(
                ["exec", "-n", ns, pod, "--", "bash", "-lc", _idf_inner(entity)],
                timeout, kubeconfig=kubeconfig)
            found = parse_idf_stdout(out)
            if found:
                LOG.info("idfcli %s via %s/%s count=%s", entity, ns, pod, len(found))
                return found, ""
            last = (err or out or "empty").strip().replace("\n", " ")[:300]
        return {}, "smsp idfcli %s/%s: %s" % (ns, pod, last)
    finally:
        if kubeconfig:
            try:
                os.remove(kubeconfig)
            except OSError:
                pass
        try:
            os.rmdir(tmp)
        except OSError:
            pass


def port_sets_for_nic(atlas_map, nic):
    want = str(nic or "").strip().lower()
    found = []
    if not want:
        return found
    for uid, rec in (atlas_map or {}).items():
        if want in (rec.get("nics") or []) and uid not in found:
            found.append(uid)
    return found


def _atlas_python():
    return _which(
        "/home/nutanix/.venvs/bin/bin/python3",
        "/home/nutanix/.venvs/flow/bin/python3",
        "")


def _run_atlas_pod(info, script, timeout):
    tmp = tempfile.mkdtemp(prefix="nic_ovn_as_")
    kubeconfig = ""
    try:
        kubeconfig, err = _flow_kubeconfig(tmp)
        if not kubeconfig:
            raise SystemExit(err or "mspctl kubeconfig failed")
        ns, pod, err = _find_pod("atlas", "atlas-0", "ntnx-flow", kubeconfig)
        if not pod:
            ns, pod, err = _find_pod("atlas", "atlas-0", "", kubeconfig)
        if not pod:
            raise SystemExit(err or "atlas pod not found")
        py = _pod_bin(
            kubeconfig, ns, pod,
            "ls /home/nutanix/.venvs/bin/bin/python3 "
            "/home/nutanix/.venvs/flow/bin/python3 2>/dev/null | head -1")
        if not py:
            raise SystemExit("no python3 in atlas pod")
        return _kubectl(
            ["exec", "-i", "-n", ns, pod, "--", py, "-"],
            timeout, kubeconfig=kubeconfig, input_text=script)
    finally:
        if kubeconfig:
            try:
                os.remove(kubeconfig)
            except OSError:
                pass
        try:
            os.rmdir(tmp)
        except OSError:
            pass


def fetch_port_set_address_sets(info, uuids, timeout):
    uuids = [str(uid).lower() for uid in (uuids or []) if uid]
    if not uuids:
        return {}
    LOG.info("address sets n=%s", len(uuids))
    script = AS_MAP_PY.replace("__UUIDS__", json.dumps(uuids))
    if (info or {}).get("platform") == "smsp":
        rc, out, err = _run_atlas_pod(info, script, timeout)
    else:
        py = _atlas_python()
        if not py:
            raise SystemExit("python3 for Atlas is missing")
        rc, out, err = _run([py, "-"], timeout, input_text=script)
    if rc != 0:
        raise SystemExit((err or out or "PortSetAddressSetMapGet failed")[:400])
    payload = _json_loads(out)
    if not isinstance(payload, dict):
        raise SystemExit("PortSetAddressSetMapGet returned no JSON object")
    LOG.info("address sets ready=%s", len(payload))
    return payload


def parse_address_sets(text):
    """OVN Address_Set rows: name,addresses. Only address_set_<uuid>.

    Port-group MAC sets (port_group_<uuid>_mac) are not IP address groups
    and are ignored.
    """
    found = {}
    reader = csv.reader(io.StringIO(text or ""))
    for row in reader:
        if not row:
            continue
        name = row[0].strip()
        if not name.startswith("address_set_"):
            continue
        uid = pg_uuid(name)
        if not UUID_RE.fullmatch(uid):
            continue
        addresses = " ".join(item.strip() for item in row[1:] if item.strip())
        found[uid] = addresses.split()
    return found


def fetch_address_sets(info, timeout):
    """All OVN IP address sets, for matching NIC addresses to peers."""
    LOG.info("address set table")
    _rc, text, _err = ovn_commands(
        info, "nb",
        [["--columns=name,addresses", "list", "Address_Set"]], timeout)
    found = parse_address_sets(text)
    LOG.info("address set table ready=%s", len(found))
    return found


def address_set_has_ip(addresses, ip):
    """True when ip is one address, inside a CIDR, or inside a range."""
    try:
        want = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return False
    for token in addresses or []:
        token = str(token or "").strip().strip('"')
        if not token:
            continue
        try:
            if "/" in token:
                net = ipaddress.ip_network(token, strict=False)
                if want.version == net.version and want in net:
                    return True
            elif "-" in token:
                lo_text, hi_text = token.split("-", 1)
                lo = ipaddress.ip_address(lo_text.strip())
                hi = ipaddress.ip_address(hi_text.strip())
                if (want.version == lo.version == hi.version
                        and int(lo) <= int(want) <= int(hi)):
                    return True
            elif want == ipaddress.ip_address(token):
                return True
        except ValueError:
            continue
    return False


def address_sets_for_ips(address_map, ips):
    """Address-set UUIDs whose addresses contain any of these NIC IPs."""
    found = []
    for ip in ips or []:
        ip = str(ip or "").strip()
        if not ip:
            continue
        for uid, addresses in (address_map or {}).items():
            if uid not in found and address_set_has_ip(addresses, ip):
                found.append(uid)
    return found


def idf_entity_exists(info, entity, uid, timeout):
    """True when IDF has this entity UUID (used to catch atlas_port ids)."""
    binary = idfcli_bin()
    if not binary:
        return False
    _rc, text, _err = _run(
        [binary, "get", "entity", "-e", entity, "-k", uid, "-o", "json"],
        timeout)
    payload = _json_loads(text)
    entities = []
    if isinstance(payload, dict):
        raw = payload.get("entity") or []
        entities = raw if isinstance(raw, list) else [raw]
    want = str(uid or "").strip().lower()
    for ent in entities:
        if not isinstance(ent, dict):
            continue
        guid = ent.get("entity_guid") or {}
        got = str(guid.get("entity_id") or "").strip().lower()
        if not want or got == want:
            return True
    return False


def _attr_values(entity, name):
    for item in (entity or {}).get("attribute_data_map") or []:
        if item.get("name") != name:
            continue
        value = item.get("value") or {}
        if value.get("str_value"):
            return [str(value.get("str_value")).strip()]
        listed = (value.get("str_list") or {}).get("value_list") or []
        return [str(item).strip() for item in listed if str(item).strip()]
    return []


def _nic_from_idf_text(text, nic):
    payload = _json_loads(text)
    entities = []
    if isinstance(payload, dict):
        raw = payload.get("entity") or []
        entities = raw if isinstance(raw, list) else [raw]
    want = str(nic or "").strip().lower()
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        guid = entity.get("entity_guid") or {}
        got = str(guid.get("entity_id") or "").strip().lower()
        if want and got and got != want:
            continue
        mac = ""
        for item in _attr_values(entity, "mac_address"):
            mac = item.lower()
            break
        return {
            "mac": mac,
            "ipv4": _attr_values(entity, "ipv4_addresses"),
            "ipv6": _attr_values(entity, "ipv6_addresses"),
        }
    return {}


def _fetch_nic_mac_smsp(nic, timeout):
    """virtual_nic from the flow-cluster IDF. PC IDF is the fallback."""
    tmp = tempfile.mkdtemp(prefix="nic_ovn_vnic_")
    kubeconfig = ""
    try:
        kubeconfig, _err = _flow_kubeconfig(tmp)
        if not kubeconfig:
            return {}
        ns, pod, _err = _smsp_idf_pod(kubeconfig)
        if not pod:
            return {}
        _rc, out, _err = _kubectl(
            ["exec", "-n", ns, pod, "--", "bash", "-lc",
             _idf_inner("virtual_nic", nic)],
            timeout, kubeconfig=kubeconfig)
        return _nic_from_idf_text(out, nic)
    finally:
        if kubeconfig:
            try:
                os.remove(kubeconfig)
            except OSError:
                pass
        try:
            os.rmdir(tmp)
        except OSError:
            pass


def fetch_nic_macs(info, nics, timeout):
    """MAC and addresses for these virtual_nic UUIDs.

    SMSP reads the flow-cluster IDF first. A miss falls back to idfcli on
    the PC, which is where the NIC entity lives on CMSP.
    """
    binary = idfcli_bin()
    found = {}
    smsp = (info or {}).get("platform") == "smsp"
    for nic in nics or []:
        nic = str(nic or "").strip()
        if not nic:
            continue
        rec = _fetch_nic_mac_smsp(nic, timeout) if smsp else {}
        if not rec and binary:
            _rc, text, _err = _run(
                [binary, "get", "entity", "-e", "virtual_nic", "-k", nic, "-o", "json"],
                timeout)
            rec = _nic_from_idf_text(text, nic)
        if rec:
            found[nic.lower()] = rec
    return found


def parse_nb_acls(text):
    rows = []
    reader = csv.reader(io.StringIO(text or ""))
    for row in reader:
        if len(row) < 6:
            continue
        acl_uuid, priority, direction, action, label = (item.strip() for item in row[:5])
        match = ",".join(row[5:]).strip()
        if not match or not UUID_RE.fullmatch(acl_uuid):
            continue
        rows.append({
            "acl": acl_uuid.lower(),
            "priority": priority,
            "direction": direction,
            "action": action,
            "label": _prio_num(label),
            "match": match,
        })
    return rows


def parse_sb_flows(text):
    found = {}
    reader = csv.reader(io.StringIO(text or ""))
    for row in reader:
        if len(row) < 4:
            continue
        flow_uuid, priority, actions, external = (item.strip() for item in row[:4])
        match = ",".join(row[4:]).strip() if len(row) > 4 else ""
        if "stage-hint=" not in external or not UUID_RE.fullmatch(flow_uuid):
            continue
        hint = external.split("stage-hint=", 1)[1].split()[0].strip(",\"")
        stage = ""
        if "stage-name=" in external:
            stage = external.split("stage-name=", 1)[1].split()[0].strip(",\"")
        if not hint or "acl_eval" not in stage:
            continue
        found.setdefault(hint, []).append({
            "priority": _prio_num(priority),
            "stage": stage,
            "actions": actions,
            "match": match,
            "cookie": flow_cookie(flow_uuid),
        })
    return found


def load_acls_for_port_sets(info, port_sets, timeout):
    """One ovn-nbctl: port groups by exact name, then those ACL uuids."""
    tokens = []
    for uid in port_sets or []:
        token = port_group_token(uid)
        if token != "port_group_" and token not in tokens:
            tokens.append(token)
    if not tokens:
        return []
    commands = [
        ["--columns=acls", "find", "Port_Group", "name=%s" % token]
        for token in tokens]
    _rc, text, _err = ovn_commands(info, "nb", commands, timeout)
    acl_uuids = []
    for item in UUID_RE.findall(text or ""):
        item = item.lower()
        if item not in acl_uuids:
            acl_uuids.append(item)
    LOG.info("port group acls=%s", len(acl_uuids))
    if not acl_uuids:
        return []
    rows = []
    step = 80
    for start in range(0, len(acl_uuids), step):
        chunk = acl_uuids[start:start + step]
        _rc, acl_text, _err = ovn_commands(
            info, "nb",
            [["--columns=_uuid,priority,direction,action,label,match", "list", "ACL"] + chunk],
            timeout)
        rows.extend(parse_nb_acls(acl_text))
    seen = set()
    unique = []
    for rec in rows:
        if rec["acl"] in seen:
            continue
        seen.add(rec["acl"])
        unique.append(rec)
    LOG.info("nic acls=%s", len(unique))
    return unique


def load_flows_and_hosts(info, hints, macs, timeout):
    """Winning logical flows, port bindings, and chassis in one ovn-sbctl."""
    wanted = []
    for hint in hints or []:
        hint = str(hint or "").strip().lower()
        if len(hint) == 8 and hint not in wanted:
            wanted.append(hint)
    commands = [[
        "--columns=_uuid,priority,actions,external_ids,match",
        "find", "Logical_Flow", "external_ids:stage-hint=%s" % hint,
    ] for hint in wanted]
    commands.append(["--columns=logical_port,mac,chassis", "list", "Port_Binding"])
    commands.append(["--columns=_uuid,name,hostname", "list", "Chassis"])
    _rc, text, _err = ovn_commands(info, "sb", commands, timeout)
    flow_lines = []
    binding_lines = []
    chassis_lines = []
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        if "stage-hint=" in line:
            flow_lines.append(line)
            continue
        first = line.split(",", 1)[0]
        if ":" in line and ":" not in first:
            binding_lines.append(line)
        else:
            chassis_lines.append(line)
    hosts = index_ovs_hosts("\n".join(binding_lines), "\n".join(chassis_lines))
    named = [host_for(hosts, "", mac) for mac in macs or [] if mac]
    LOG.info("ovs hosts=%s named=%s", len(hosts), ",".join(item for item in named if item))
    return parse_sb_flows("\n".join(flow_lines)), hosts


def index_ovs_hosts(binding_text, chassis_text):
    names = {}
    reader = csv.reader(io.StringIO(chassis_text or ""))
    for row in reader:
        if len(row) < 3:
            continue
        uid, name, hostname = (item.strip() for item in row[:3])
        if uid in ("_uuid", "uuid"):
            continue
        label = hostname or name
        if uid:
            names[uid.lower()] = label
        if name:
            names[name.lower()] = label
    hosts = {}
    reader = csv.reader(io.StringIO(binding_text or ""))
    for row in reader:
        if len(row) < 2:
            continue
        if len(row) >= 3:
            logical, mac, chassis = (item.strip() for item in row[:3])
        else:
            logical, mac, chassis = row[0].strip(), "", row[1].strip()
        if logical in ("logical_port", ""):
            continue
        host = names.get(chassis.lower(), chassis)
        hosts[logical.lower()] = host
        for token in mac.replace('"', " ").split():
            if ":" in token:
                hosts[token.lower()] = host
    return hosts


def acl_owner(rec):
    if rec.get("direction") == "from-lport":
        found = OWNER_OUT.search(rec.get("match") or "")
    elif rec.get("direction") == "to-lport":
        found = OWNER_IN.search(rec.get("match") or "")
    else:
        return ""
    return pg_uuid(found.group(1)) if found else ""


def _match_family(match):
    low = (match or "").lower()
    has4 = re.search(r"\bip4\b", low) is not None
    has6 = re.search(r"\bip6\b", low) is not None
    if has4 and not has6:
        return "ip4"
    if has6 and not has4:
        return "ip6"
    return ""


def _numbers(text):
    return [int(item) for item in re.findall(r"\d+", text or "")]


def _parsed_ranges(match, proto):
    low = (match or "").lower()
    if proto in ("icmp", "icmp6"):
        if "icmp" not in low:
            return "absent", ()
        types = tuple(int(item) for item in re.findall(r"icmp6?\.type == (\d+)", low))
        return "icmp", types
    if proto not in low:
        return "absent", ()
    if "%s.dst" % proto not in low:
        return "any", ()
    ranges = []
    for item in re.findall(r"%s\.dst == (\d+)" % proto, low):
        ranges.append((int(item), int(item)))
    for brace in re.findall(r"%s\.dst == \{([0-9, ]+)\}" % proto, low):
        for item in _numbers(brace):
            ranges.append((item, item))
    for lo, hi in re.findall(
            r"%s\.dst >= (\d+).*?%s\.dst <= (\d+)" % (proto, proto), low):
        ranges.append((int(lo), int(hi)))
    return "ranges", tuple(ranges)


def acl_covers(match, proto, port, family="ip4"):
    got = _match_family(match)
    if family and got and got != family:
        return False
    proto = str(proto or "").lower()
    kind, spec = _parsed_ranges(match, proto)
    if kind == "absent":
        low = (match or "").lower()
        return not any(token in low for token in ("tcp", "udp", "icmp"))
    if kind == "any":
        return True
    if kind == "icmp":
        return not spec or int(port) in spec
    if kind == "ranges":
        value = int(port)
        return any(lo <= value <= hi for lo, hi in spec)
    return False


def _peer_ids(match, direction):
    rule = PEER_DST if direction == "from-lport" else PEER_SRC
    return [pg_uuid(item) for item in rule.findall(match or "")]


def _is_monitor(rec):
    role = ROLE_BY_PRIORITY.get(_prio_num(rec.get("priority")), "")
    return role.startswith("monitor_")


def _stage_effect(rec):
    if rec is None:
        return "allow"
    if rec.get("action") == "drop" and not _is_monitor(rec):
        return "deny"
    return "allow"


def _pick_winner(rows):
    if not rows:
        return None
    best = max(_prio_num(rec["priority"]) for rec in rows)
    top = [rec for rec in rows if _prio_num(rec["priority"]) == best]
    drops = [rec for rec in top if rec.get("action") == "drop"]
    return drops[0] if drops else top[0]


IP_PROTOCOLS = {
    "1": "icmp",
    "6": "tcp",
    "17": "udp",
    "47": "gre",
    "50": "esp",
    "51": "ah",
    "58": "icmp6",
    "112": "vrrp",
    "132": "sctp",
}
PORT_MATCH_RE = re.compile(
    r"\b(tcp|udp|sctp)\.(src|dst)\s*(==|!=|>=|<=|>|<)\s*"
    r"(\{[^{}]*\}|[^\s&|)]+)", re.I)
IP_PROTO_RE = re.compile(
    r"\bip\.proto\s*==\s*(\{[^{}]*\}|[^\s&|)]+)", re.I)
ICMP_FIELD_RE = re.compile(
    r"\b(icmp6?)\.(type|code)\s*(==|!=|>=|<=|>|<)\s*"
    r"(\{[^{}]*\}|[^\s&|)]+)", re.I)


def _unique(items):
    found = []
    for item in items:
        if item not in found:
            found.append(item)
    return found


def _match_list(token):
    """One match value, which may be a brace list, without duplicates."""
    text = str(token or "").strip().strip('"')
    if text.startswith("{") and text.endswith("}"):
        return _unique([
            item.strip().strip('"') for item in text[1:-1].split(",")
            if item.strip()])
    return [text] if text else []


def _generated_address_set_ids(port_set_address_map, uid):
    rec = (port_set_address_map or {}).get(str(uid or "").lower()) or {}
    found = []
    for key in ("ipv4", "ipv6"):
        got = str(rec.get(key) or "").strip().lower()
        if UUID_RE.fullmatch(got) and got != ZERO and got not in found:
            found.append(got)
    return found


def _address_token_text(uid, address_sets, port_set_address_map):
    """Resolve an address-set UUID to its live addresses, never invent them."""
    uid = str(uid or "").strip().lower()
    addresses = (address_sets or {}).get(uid)
    if addresses is None:
        generated = _generated_address_set_ids(port_set_address_map, uid)
        merged = []
        for generated_uid in generated:
            for item in (address_sets or {}).get(generated_uid) or []:
                if item not in merged:
                    merged.append(item)
        if generated:
            addresses = merged
    if addresses is None:
        return ""
    if not addresses:
        return "address-set:%s (empty)" % uid
    return ", ".join(str(item) for item in addresses)


def _match_token_text(token, port_set_names, address_sets, port_set_address_map):
    text = str(token or "").strip().strip('"')
    if not text:
        return ""
    if text.startswith("{") and text.endswith("}"):
        return ", ".join(
            _match_token_text(
                item, port_set_names, address_sets, port_set_address_map)
            for item in text[1:-1].split(",") if item.strip())
    low = text.lower()
    is_port_set = low.startswith("@port_group_") or low.startswith("port_group_")
    is_address_set = (
        low.startswith("$address_set_") or low.startswith("@address_set_")
        or low.startswith("address_set_"))
    if is_port_set or is_address_set:
        uid = pg_uuid(text)
        if is_port_set:
            name = ((port_set_names or {}).get(uid) or {}).get("name") or ""
            return "port-set:%s" % (name or uid)
        resolved = _address_token_text(
            uid, address_sets, port_set_address_map)
        if resolved:
            return resolved
        if uid in (port_set_names or {}):
            name = (port_set_names[uid] or {}).get("name") or uid
            return "port-set:%s (address-set not found)" % name
        return "address-set:%s (not found)" % uid
    return text


def match_side_text(match, side, port_set_names, address_sets,
                    port_set_address_map=None):
    """Source/destination IP expressions in one ACL match.

    A match can AND several constraints, e.g. an IP source must be in two
    address sets. Keep that relation rather than silently reducing it to a
    comma-separated list. An unconstrained side is any.
    """
    parts = []
    previous_end = None
    for found in MATCH_SIDE_RE.finditer(match or ""):
        if found.group(1).lower() != side:
            continue
        value = _match_token_text(
            found.group(2), port_set_names, address_sets,
            port_set_address_map)
        if not value:
            continue
        if parts:
            between = (match or "")[previous_end:found.start()]
            joiner = " OR " if "||" in between else " AND "
            parts.append(joiner)
        parts.append(value)
        previous_end = found.end()
    return "".join(parts) if parts else "any"


def match_family_text(match):
    return _match_family(match) or "any"


def match_protocols(match):
    low = (match or "").lower()
    found = []
    if re.search(r"\bicmp6\b", low):
        found.append("icmp6")
    elif re.search(r"\bicmp\b", low):
        found.append("icmp")
    for proto in ("tcp", "udp", "sctp"):
        if re.search(r"\b%s(?:\.|\b)" % proto, low):
            found.append(proto)
    for token in IP_PROTO_RE.findall(match or ""):
        for item in _match_list(token):
            found.append(IP_PROTOCOLS.get(item, "ip.proto %s" % item))
    if not found:
        if re.search(r"\barp\b", low):
            found.append("arp")
        elif re.search(r"\b(?:nd|ipv6_nd)\b", low):
            found.append("nd")
    return _unique(found)


def _port_expr_text(match, proto):
    found = []
    for proto_name, side, op, token in PORT_MATCH_RE.findall(match or ""):
        if proto_name.lower() != proto:
            continue
        values = _match_list(token)
        if not values:
            continue
        value = ",".join(values)
        if op == "==":
            found.append("%s %s" % (side, value))
        else:
            found.append("%s %s %s" % (side, op, value))
    return ", ".join(_unique(found))


def match_ports(match, protocols):
    """Transport ports or ICMP type/code, e.g. dst 8000, type 8."""
    low = (match or "").lower()
    found = []
    if "tcp" in protocols:
        found.append(_port_expr_text(match, "tcp") or "any")
    if "udp" in protocols:
        found.append(_port_expr_text(match, "udp") or "any")
    if "sctp" in protocols:
        found.append(_port_expr_text(match, "sctp") or "any")
    for icmp_name, field, op, token in ICMP_FIELD_RE.findall(match or ""):
        if icmp_name.lower() == "icmp6" and "icmp6" not in protocols:
            continue
        if icmp_name.lower() == "icmp" and "icmp" not in protocols:
            continue
        values = _match_list(token)
        if not values:
            continue
        value = ",".join(values)
        found.append("%s%s%s" % (
            field, " " if op == "==" else " %s " % op, value))
    if found:
        return ", ".join(_unique(found))
    if any(proto in protocols for proto in ("tcp", "udp", "sctp")):
        return "any"
    return ""


def acl_table_row(rec, port_set_names, address_sets,
                  port_set_address_map=None):
    match = rec.get("match") or ""
    protocols = match_protocols(match)
    owner = acl_owner(rec)
    return {
        "priority": str(rec.get("priority") or ""),
        "family": match_family_text(match),
        "direction": rec.get("direction") or "",
        "port_set": (
            ((port_set_names or {}).get(owner) or {}).get("name")
            or owner or "-"),
        "action": rec.get("action") or "",
        "effect": _stage_effect(rec),
        "protocol": "/".join(protocols) if protocols else "any",
        "ports": match_ports(match, protocols),
        "source": match_side_text(
            match, "src", port_set_names, address_sets,
            port_set_address_map),
        "destination": match_side_text(
            match, "dst", port_set_names, address_sets,
            port_set_address_map),
        "acl": rec.get("acl") or "",
        "label": str(rec.get("label") or 0),
    }


def _wrapped_cell(text, width):
    lines = []
    for part in str(text or "").splitlines() or [""]:
        # Addresses are never abbreviated. Do not split a full IPv6 address
        # just to keep a column narrow; wrap at the separators instead.
        lines.extend(textwrap.wrap(
            part, width=width, break_long_words=False,
            break_on_hyphens=False) or [""])
    return lines or [""]


def write_table(handle, rows, columns):
    """Small stdlib-only fixed-width table with wrapped cells.

    columns is (heading, row-key, maximum-width). Long addresses are wrapped
    across lines, never shortened: an IPv4 or IPv6 address stays complete.
    """
    if not rows:
        return
    widths = []
    for header, key, cap in columns:
        content = max(
            [len(str(header))]
            + [len(line) for row in rows
               for line in str(row.get(key, "")).splitlines() or [""]])
        widths.append(max(len(str(header)), min(cap, content)))
    handle.write(" | ".join(
        str(header).ljust(width)
        for (header, _key, _cap), width in zip(columns, widths)).rstrip()
        + "\n")
    handle.write("-+-".join("-" * width for width in widths).rstrip() + "\n")
    keys = [key for _header, key, _cap in columns]
    for row in rows:
        cells = [
            _wrapped_cell(row.get(key, ""), width)
            for key, width in zip(keys, widths)]
        for line_no in range(max(len(cell) for cell in cells)):
            handle.write(" | ".join(
                (cell[line_no] if line_no < len(cell) else "").ljust(width)
                for cell, width in zip(cells, widths)).rstrip() + "\n")


def write_acl_endpoints(handle, entries):
    """Actual NIC IPs immediately above the ACL table.

    entries is (label, nic_uuid, facts), where label is source/destination.
    All configured IPv4 and IPv6 addresses are printed in full.
    """
    lines = []
    for label, nic, facts in entries:
        rec = (facts or {}).get(str(nic or "").strip().lower()) or {}
        ips = list(rec.get("ipv4") or []) + list(rec.get("ipv6") or [])
        lines.append("%s IP: %s" % (
            str(label).capitalize(),
            ", ".join(str(ip) for ip in ips) if ips else "none"))
    handle.write("\n" + "\n".join(lines) + "\n")


def write_acl_tables(handle, groups, port_set_names, address_sets,
                     port_set_address_map=None):
    """Human-readable ACL table(s) printed after the raw output."""
    columns = [
        ("Priority", "priority", 8),
        ("Family", "family", 6),
        ("Direction", "direction", 11),
        ("Port set", "port_set", 24),
        ("Action", "action", 14),
        ("Effect", "effect", 7),
        ("Protocol", "protocol", 10),
        ("Ports", "ports", 18),
        ("Source IP", "source", 44),
        ("Destination IP", "destination", 44),
        ("ACL", "acl", 36),
        ("Label", "label", 7),
    ]
    for label, rows in groups:
        handle.write("\n%s table=%s\n" % (label, len(rows)))
        table_rows = [
            acl_table_row(rec, port_set_names, address_sets,
                          port_set_address_map)
            for rec in rows]
        if not table_rows:
            handle.write("(none)\n")
            continue
        write_table(handle, table_rows, columns)


def _sb_hits(rec, flows):
    hint = acl_hint(rec["acl"])
    stage = SB_STAGE.get(rec.get("direction"), "")
    expect = _prio_num(rec.get("priority"))
    expect = expect + SB_ACL_PRI_OFFSET if expect >= 0 else -1
    hits = [
        flow for flow in (flows or {}).get(hint, [])
        if flow["stage"] == stage and flow["priority"] == expect]
    cookies = sorted({flow["cookie"] for flow in hits if flow.get("cookie")})
    actions = [flow.get("actions") or "" for flow in hits]
    return stage, expect, cookies, actions


def matching_acls(nb_rows, owners, direction, peer_sets, proto, port,
                  remote_peer=False, family="ip4"):
    owners = set(owners or [])
    peers = set(peer_sets or [])
    found = []
    for rec in nb_rows or []:
        if rec.get("direction") != direction:
            continue
        owner = acl_owner(rec)
        if owner not in owners:
            continue
        if not acl_covers(rec.get("match"), proto, port, family):
            continue
        named = _peer_ids(rec.get("match"), direction)
        if remote_peer:
            if named:
                continue
        elif named and not any(item in peers for item in named):
            continue
        found.append(rec)
    return found


def endpoint_state(facts, port_sets, addr_sets, atlas_port=False):
    """local, remote, or invalid for one --src/--dst argument.

    A NIC with no port group is still local when IDF knows it or an OVN
    address set contains its address. Only a NIC with none of those is
    remote. An atlas_port UUID is never a valid NIC argument.
    """
    if atlas_port:
        return "invalid"
    if facts or port_sets or addr_sets:
        return "local"
    return "remote"


def check_endpoint_states(src, dst, src_state, dst_state):
    bad = [
        label for label, state in (("--src", src_state), ("--dst", dst_state))
        if state == "invalid"]
    if bad:
        raise SystemExit(
            "%s must be a virtual_nic UUID, not an atlas_port UUID" %
            " and ".join(bad))
    if src_state == "remote" and dst_state == "remote":
        raise SystemExit(
            "neither %s nor %s is a local virtual_nic; "
            "pass virtual_nic UUIDs, not atlas_port UUIDs" % (src, dst))


def traffic_verdict(nb_rows, src_sets, dst_sets, src_addr, dst_addr,
                    proto, port, family="ip4", src_state=None, dst_state=None):
    if src_state is None:
        src_state = "local" if (src_sets or src_addr) else "remote"
    if dst_state is None:
        dst_state = "local" if (dst_sets or dst_addr) else "remote"
    src_remote = src_state == "remote"
    dst_remote = dst_state == "remote"
    src_stage = bool(src_sets)
    dst_stage = bool(dst_sets)
    outgoing = None
    incoming = None
    if src_stage:
        outgoing = _pick_winner(matching_acls(
            nb_rows, src_sets, "from-lport", set(dst_sets) | set(dst_addr),
            proto, port, remote_peer=dst_remote, family=family))
    if dst_stage:
        incoming = _pick_winner(matching_acls(
            nb_rows, dst_sets, "to-lport", set(src_sets) | set(src_addr),
            proto, port, remote_peer=src_remote, family=family))
    effects = []
    if src_stage:
        effects.append(_stage_effect(outgoing))
    if dst_stage:
        effects.append(_stage_effect(incoming))
    verdict = "deny" if "deny" in effects else "allow"
    return outgoing, incoming, verdict, src_remote, dst_remote


def _stage_report(rec, flows):
    if not rec:
        return None
    stage, sb_pri, cookies, actions = _sb_hits(rec, flows)
    return {
        "acl": rec["acl"],
        "priority": rec["priority"],
        "direction": rec["direction"],
        "action": rec["action"],
        "label": rec.get("label") or 0,
        "match": rec.get("match") or "",
        "port_set": acl_owner(rec),
        "stage": stage,
        "sb_priority": sb_pri if sb_pri >= 0 else "",
        "cookie": cookies,
        "actions": actions,
        "effect": _stage_effect(rec),
    }


def host_for(hosts, nic, mac=""):
    want = str(nic or "").strip().lower()
    mac_key = str(mac or "").strip().lower()
    if mac_key and mac_key in (hosts or {}):
        return hosts[mac_key]
    if not want:
        return ""
    for key in (want, "port_%s" % want, want.replace("-", "_")):
        if key in (hosts or {}):
            return hosts[key]
    folded = want.replace("-", "_")
    for key, host in (hosts or {}).items():
        if folded and folded in key.replace("-", "_"):
            return host
    return ""


def _mac_of(facts, nic):
    rec = (facts or {}).get(str(nic or "").lower())
    if isinstance(rec, dict):
        return rec.get("mac") or ""
    if isinstance(rec, str):
        return rec
    return ""


def nic_families(facts, nic):
    rec = (facts or {}).get(str(nic or "").lower())
    if not isinstance(rec, dict):
        return ["ip4"]
    found = []
    if rec.get("ipv4"):
        found.append("ip4")
    if rec.get("ipv6"):
        found.append("ip6")
    return found or ["ip4"]


def families_for(facts, src, dst):
    present = set(nic_families(facts, src)) | set(nic_families(facts, dst))
    order = [family for family in ("ip4", "ip6") if family in present]
    return order or ["ip4"]


def _family_addrs(address_map, uids, family):
    key = "ipv6" if family == "ip6" else "ipv4"
    found = []
    for uid in uids or []:
        got = str((address_map or {}).get(uid, {}).get(key) or "").strip().lower()
        if UUID_RE.fullmatch(got) and got != ZERO and got not in found:
            found.append(got)
    return found


def endpoint_report(nic, facts, address_sets=None):
    rec = (facts or {}).get(str(nic or "").strip().lower()) or {}
    report = {
        "nic": str(nic or "").strip().lower(),
        "mac": str(rec.get("mac") or "").strip().lower(),
        "ipv4": list(rec.get("ipv4") or []),
        "ipv6": list(rec.get("ipv6") or []),
    }
    wanted = []
    for uid in address_sets or []:
        if uid and uid not in wanted:
            wanted.append(uid)
    if wanted:
        report["address_sets"] = wanted
    return report


def write_endpoint(handle, role, nic, facts, address_sets=None):
    handle.write("NIC %s: %s\n" % (
        role, json.dumps(
            endpoint_report(nic, facts, address_sets), separators=(",", ":"))))


def directional_acls(nb_rows, owners, direction):
    """All ACLs of one direction on the given port sets, highest first."""
    owners = set(owners or [])
    found = [
        rec for rec in nb_rows or []
        if rec.get("direction") == direction and acl_owner(rec) in owners]
    return sorted(
        found, key=lambda rec: _prio_num(rec.get("priority")), reverse=True)


def write_acl_group(handle, label, rows, host, include_details=True):
    handle.write("%s acls=%s\n" % (label, len(rows)))
    if not include_details:
        return
    for rec in rows:
        handle.write("OVN NB %s: %s\n" % (label, json.dumps({
            "acl": rec.get("acl") or "",
            "priority": rec.get("priority") or "",
            "direction": rec.get("direction") or "",
            "action": rec.get("action") or "",
            "label": rec.get("label") or 0,
            "match": rec.get("match") or "",
            "port_set": acl_owner(rec),
            "effect": _stage_effect(rec),
            "ovs_host": host,
        }, separators=(",", ":"))))


def write_directional_acls(nb_rows, src_sets, dst_sets, hosts, macs,
                           src, dst, handle):
    """Every source from-lport ACL and every destination to-lport ACL.

    These are all Northbound rules on the two NICs' port sets. The winning
    rule for the requested protocol/port is still printed by write_traffic.
    """
    for label, owners, direction, nic in (
            ("source outgoing", src_sets, "from-lport", src),
            ("destination incoming", dst_sets, "to-lport", dst)):
        rows = directional_acls(nb_rows, owners, direction)
        write_acl_group(
            handle, label, rows, host_for(hosts, nic, _mac_of(macs, nic)))


def write_nic_acls(nb_rows, nic_sets, hosts, macs, nic, handle,
                   include_details=True):
    """Incoming/outgoing ACL counts and, by default, every ACL for one NIC."""
    host = host_for(hosts, nic, _mac_of(macs, nic))
    for label, direction in (
            ("incoming", "to-lport"), ("outgoing", "from-lport")):
        rows = directional_acls(nb_rows, nic_sets, direction)
        write_acl_group(handle, label, rows, host, include_details)


def write_traffic(src, dst, proto, port, outgoing, incoming, verdict,
                  flows, hosts, handle, src_remote=False, dst_remote=False,
                  macs=None, family="ip4"):
    macs = macs or {}
    handle.write(
        "traffic src=%s dst=%s proto=%s port=%s family=%s\n" % (
            src, dst, proto, port, family))
    for label, rec, nic, remote in (
            ("outgoing", outgoing, src, src_remote),
            ("incoming", incoming, dst, dst_remote)):
        if remote:
            handle.write("OVN NB %s: %s\n" % (
                label, json.dumps(
                    {"family": family, "ovs_host": "remote"},
                    separators=(",", ":"))))
            handle.write("OVN SB %s: remote\n" % label)
            continue
        host = host_for(hosts, nic, _mac_of(macs, nic))
        has_family = family in nic_families(macs, nic)
        report = _stage_report(rec, flows) if has_family else None
        if not report:
            handle.write("OVN NB %s: %s\n" % (
                label, json.dumps(
                    {"family": family, "ovs_host": host},
                    separators=(",", ":"))))
            handle.write("OVN SB %s: none\n" % label)
        else:
            handle.write("OVN NB %s: %s\n" % (
                label, json.dumps({
                    "acl": report["acl"],
                    "priority": report["priority"],
                    "direction": report["direction"],
                    "action": report["action"],
                    "label": report["label"],
                    "match": report["match"],
                    "port_set": report["port_set"],
                    "effect": report["effect"],
                    "family": family,
                    "ovs_host": host,
                }, separators=(",", ":"))))
            handle.write("OVN SB %s: %s\n" % (
                label, json.dumps({
                    "stage": report["stage"],
                    "sb_priority": report["sb_priority"],
                    "cookie": report["cookie"],
                    "cookie_hex": cookie_hex(report["cookie"]),
                    "actions": report["actions"],
                }, separators=(",", ":"))))
    handle.write("verdict: %s\n" % verdict)


def _spawn(fn, args):
    box = {}

    def run():
        try:
            box["value"] = fn(*args)
        except BaseException as exc:
            box["error"] = exc

    thread = threading.Thread(target=run)
    thread.start()
    return thread, box


def _join(thread, box):
    thread.join()
    if box.get("error") is not None:
        raise box["error"]
    return box.get("value")


def nic_acl_main(info, args, role, nic):
    """One-NIC mode: current identity plus every incoming/outgoing ACL."""
    if not UUID_RE.fullmatch(str(nic or "").strip()):
        raise SystemExit("--%s must be a virtual_nic UUID: %s" % (role, nic))
    timeout = min(int(args.timeout), 300)
    atlas_map = fetch_idf_port_sets(info, timeout)
    nic_sets = port_sets_for_nic(atlas_map, nic)
    LOG.info("nic port sets %s=%s", role, len(nic_sets))
    mac_thread, mac_box = _spawn(
        fetch_nic_macs, (info, [nic], min(int(args.timeout), 120)))
    nb_rows = load_acls_for_port_sets(info, nic_sets, timeout)
    address_sets = fetch_address_sets(info, min(int(args.timeout), 180))
    macs = _join(mac_thread, mac_box)
    facts = (macs or {}).get(str(nic).strip().lower()) or {}
    addr_by_family = {
        "ip4": address_sets_for_ips(address_sets, facts.get("ipv4") or []),
        "ip6": address_sets_for_ips(address_sets, facts.get("ipv6") or []),
    }
    addr_all = []
    for family in ("ip4", "ip6"):
        for uid in addr_by_family[family]:
            if uid not in addr_all:
                addr_all.append(uid)
    if not facts and not nic_sets and not addr_all:
        if idf_entity_exists(info, "atlas_port", nic, min(int(args.timeout), 60)):
            raise SystemExit(
                "--%s must be a virtual_nic UUID, not an atlas_port UUID" % role)
        if not idf_entity_exists(
                info, "virtual_nic", nic, min(int(args.timeout), 60)):
            raise SystemExit(
                "--%s is not a local virtual_nic UUID: %s" % (role, nic))
    write_endpoint(sys.stdout, role, nic, macs, addr_all)
    _flows, hosts = load_flows_and_hosts(
        info, [], [_mac_of(macs, nic)], min(int(args.timeout), 180))
    write_nic_acls(
        nb_rows, nic_sets, hosts, macs, nic, sys.stdout,
        include_details=getattr(args, "all_acls", False))
    if getattr(args, "all_acls", False):
        write_acl_endpoints(sys.stdout, [(
            "source" if role == "src" else "destination", nic, macs)])
        write_acl_tables(sys.stdout, [
            ("incoming ACL",
             directional_acls(nb_rows, nic_sets, "to-lport")),
            ("outgoing ACL",
             directional_acls(nb_rows, nic_sets, "from-lport")),
        ], atlas_map, address_sets)
    sys.stdout.flush()
    return 0


def traffic_main(info, args):
    proto = str(args.proto or "").strip().lower()
    if not args.src or not args.dst or args.port is None or not proto:
        raise SystemExit(
            "traffic check needs --src, --dst, --port, and --proto; "
            "or pass only --dst (or only --src) to list one NIC's ACLs")
    if proto not in ("tcp", "udp", "icmp"):
        raise SystemExit("traffic check needs --proto tcp, udp, or icmp")
    for label, value in (("--src", args.src), ("--dst", args.dst)):
        if not UUID_RE.fullmatch(str(value or "").strip()):
            raise SystemExit("%s must be a virtual_nic UUID: %s" % (label, value))
    atlas_map = fetch_idf_port_sets(info, min(int(args.timeout), 300))
    src_sets = port_sets_for_nic(atlas_map, args.src)
    dst_sets = port_sets_for_nic(atlas_map, args.dst)
    wanted = []
    for uid in src_sets + dst_sets:
        if uid not in wanted:
            wanted.append(uid)
    LOG.info("nic port sets src=%s dst=%s", len(src_sets), len(dst_sets))
    addr_thread, addr_box = _spawn(
        fetch_port_set_address_sets, (info, wanted, min(int(args.timeout), 300)))
    mac_thread, mac_box = _spawn(
        fetch_nic_macs, (info, [args.src, args.dst], min(int(args.timeout), 120)))
    nb_rows = load_acls_for_port_sets(info, wanted, min(int(args.timeout), 180))
    address_sets = fetch_address_sets(info, min(int(args.timeout), 180))
    address_map = _join(addr_thread, addr_box)
    macs = _join(mac_thread, mac_box)
    src_facts = (macs or {}).get(str(args.src).strip().lower()) or {}
    dst_facts = (macs or {}).get(str(args.dst).strip().lower()) or {}
    src_addr_by_family = {
        "ip4": address_sets_for_ips(address_sets, src_facts.get("ipv4") or []),
        "ip6": address_sets_for_ips(address_sets, src_facts.get("ipv6") or []),
    }
    dst_addr_by_family = {
        "ip4": address_sets_for_ips(address_sets, dst_facts.get("ipv4") or []),
        "ip6": address_sets_for_ips(address_sets, dst_facts.get("ipv6") or []),
    }
    src_atlas = False
    dst_atlas = False
    if not src_facts and not src_sets:
        src_atlas = idf_entity_exists(
            info, "atlas_port", args.src, min(int(args.timeout), 60))
    if not dst_facts and not dst_sets:
        dst_atlas = idf_entity_exists(
            info, "atlas_port", args.dst, min(int(args.timeout), 60))
    src_state = endpoint_state(
        src_facts, src_sets,
        src_addr_by_family["ip4"] + src_addr_by_family["ip6"],
        atlas_port=src_atlas)
    dst_state = endpoint_state(
        dst_facts, dst_sets,
        dst_addr_by_family["ip4"] + dst_addr_by_family["ip6"],
        atlas_port=dst_atlas)
    check_endpoint_states(args.src, args.dst, src_state, dst_state)
    for label, uid, state in (
            ("--src", args.src, src_state), ("--dst", args.dst, dst_state)):
        if state == "remote":
            sys.stderr.write(
                "warning: %s %s is not a local virtual_nic; "
                "treating it as remote\n" % (label, uid))
    src_addr_all = []
    dst_addr_all = []
    for family in ("ip4", "ip6"):
        for uid in src_addr_by_family[family]:
            if uid not in src_addr_all:
                src_addr_all.append(uid)
        for uid in dst_addr_by_family[family]:
            if uid not in dst_addr_all:
                dst_addr_all.append(uid)
    write_endpoint(sys.stdout, "src", args.src, macs, src_addr_all)
    write_endpoint(sys.stdout, "dst", args.dst, macs, dst_addr_all)
    planned = []
    hints = []
    for family in families_for(macs, args.src, args.dst):
        src_addr = _family_addrs(address_map, src_sets, family)
        dst_addr = _family_addrs(address_map, dst_sets, family)
        for uid in src_addr_by_family[family]:
            if uid not in src_addr:
                src_addr.append(uid)
        for uid in dst_addr_by_family[family]:
            if uid not in dst_addr:
                dst_addr.append(uid)
        outgoing, incoming, verdict, src_remote, dst_remote = traffic_verdict(
            nb_rows, src_sets, dst_sets, src_addr, dst_addr,
            proto, args.port, family=family,
            src_state=src_state, dst_state=dst_state)
        planned.append((family, outgoing, incoming, verdict, src_remote, dst_remote))
        for rec in (outgoing, incoming):
            hint = acl_hint((rec or {}).get("acl"))
            if hint and hint not in hints:
                hints.append(hint)
    flows, hosts = load_flows_and_hosts(
        info, hints, [_mac_of(macs, args.src), _mac_of(macs, args.dst)],
        min(int(args.timeout), 180))
    if getattr(args, "all_acls", False):
        write_directional_acls(
            nb_rows, src_sets, dst_sets, hosts, macs,
            args.src, args.dst, sys.stdout)
    for family, outgoing, incoming, verdict, src_remote, dst_remote in planned:
        write_traffic(
            args.src, args.dst, proto, args.port, outgoing, incoming, verdict,
            flows, hosts, sys.stdout, src_remote=src_remote,
            dst_remote=dst_remote, macs=macs, family=family)
    if getattr(args, "all_acls", False):
        write_acl_endpoints(sys.stdout, [
            ("source", args.src, macs),
            ("destination", args.dst, macs),
        ])
        write_acl_tables(sys.stdout, [
            ("source outgoing ACL",
             directional_acls(nb_rows, src_sets, "from-lport")),
            ("destination incoming ACL",
             directional_acls(nb_rows, dst_sets, "to-lport")),
        ], atlas_map, address_sets, address_map)
    sys.stdout.flush()
    return 0


def self_test():
    src_set = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
    dst_set = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"
    if port_group_token(src_set) != "port_group_aaaaaaaa_1111_4111_8111_aaaaaaaaaaaa":
        raise SystemExit("port group token")
    allow = {
        "acl": "11111111-1111-4111-8111-111111111111",
        "priority": "1050", "direction": "from-lport", "action": "allow-related",
        "label": 92580,
        "match": "inport == @port_group_aaaaaaaa_1111_4111_8111_aaaaaaaaaaaa && ip4 && tcp && tcp.dst == 80",
    }
    ip6 = {
        "acl": "241d9ec4-b1af-4507-9755-c3ea9ca046c5",
        "priority": "1090", "direction": "from-lport", "action": "drop",
        "label": 196625,
        "match": "inport == @port_group_aaaaaaaa_1111_4111_8111_aaaaaaaaaaaa && ip6",
    }
    outgoing, _incoming, verdict, _sr, _dr = traffic_verdict(
        [allow, ip6], [src_set], [dst_set], [], [], "tcp", 80, family="ip4")
    if verdict != "allow" or outgoing["acl"] != allow["acl"]:
        raise SystemExit("ip6 deny won an ip4 packet: %s" % outgoing)
    outgoing, _incoming, verdict, _sr, _dr = traffic_verdict(
        [allow, ip6], [src_set], [dst_set], [], [], "tcp", 80, family="ip6")
    if verdict != "deny" or not outgoing["acl"].startswith("241d9ec4"):
        raise SystemExit("ip6 packet missed the ip6 deny")
    peer_as = "cccccccc-3333-4333-8333-cccccccccccc"
    peer_token = peer_as.replace("-", "_")
    specific = {
        "acl": "33333333-3333-4333-8333-333333333333",
        "priority": "1100", "direction": "from-lport", "action": "allow-related",
        "label": 1,
        "match": (
            "inport == @port_group_aaaaaaaa_1111_4111_8111_aaaaaaaaaaaa && "
            "ip4.dst == $address_set_%s && tcp && tcp.dst == 22" % peer_token),
    }
    generic = {
        "acl": "44444444-4444-4444-8444-444444444444",
        "priority": "1045", "direction": "from-lport", "action": "drop",
        "label": 2,
        "match": "inport == @port_group_aaaaaaaa_1111_4111_8111_aaaaaaaaaaaa && ip4",
    }
    outgoing, _incoming, verdict, _sr, _dr = traffic_verdict(
        [generic, specific], [src_set], [dst_set], [], [peer_as],
        "tcp", 22, family="ip4")
    if verdict != "allow" or not outgoing["acl"].startswith("33333333"):
        raise SystemExit("address set peer was not selected: %s" % outgoing)
    outgoing, _incoming, verdict, _sr, _dr = traffic_verdict(
        [generic, specific], [src_set], [dst_set], [], [ZERO],
        "tcp", 22, family="ip4")
    if verdict != "deny" or not outgoing["acl"].startswith("44444444"):
        raise SystemExit("zero address set counted as a peer: %s" % outgoing)
    ip6_as = "dddddddd-4444-4444-8444-dddddddddddd"
    ip6_specific = {
        "acl": "55555555-5555-4555-8555-555555555555",
        "priority": "1100", "direction": "to-lport", "action": "allow-related",
        "label": 3,
        "match": (
            "ip6.src == $address_set_%s && tcp && tcp.dst == 22 && "
            "outport == @port_group_bbbbbbbb_2222_4222_8222_bbbbbbbbbbbb"
            % ip6_as.replace("-", "_")),
    }
    _outgoing, incoming, verdict, _sr, _dr = traffic_verdict(
        [ip6_specific, generic], [src_set], [dst_set], [ip6_as], [],
        "tcp", 22, family="ip6")
    if verdict != "allow" or not incoming["acl"].startswith("55555555"):
        raise SystemExit("ipv6 address set peer was not selected: %s" % incoming)
    if _family_addrs({dst_set: {"ipv4": ZERO, "ipv6": ip6_as}}, [dst_set], "ip4"):
        raise SystemExit("zero ipv4 address set was used")
    if _family_addrs({dst_set: {"ipv4": ZERO, "ipv6": ip6_as}}, [dst_set], "ip6") != [ip6_as]:
        raise SystemExit("ipv6 address set fallback failed")
    if "virtual_nic" not in _idf_inner("virtual_nic", src_set):
        raise SystemExit("smsp idf command")
    monitor = {
        "acl": "22222222-2222-4222-8222-222222222222",
        "priority": "1017", "direction": "from-lport", "action": "drop",
        "label": 0, "match": "inport == @port_group_aaaaaaaa_1111_4111_8111_aaaaaaaaaaaa && ip4",
    }
    if _stage_effect(monitor) != "allow":
        raise SystemExit("monitor drop denied")
    flows = parse_sb_flows(
        "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa,2050,reg8[16] = 1,"
        "stage-hint=11111111 stage-name=ls_in_acl_eval,inport")
    _stage, pri, cookies, actions = _sb_hits(allow, flows)
    if pri != 2050 or cookies != [0xaaaaaaaa] or "reg8[16]" not in actions[0]:
        raise SystemExit("sb hits %s %s %s" % (pri, cookies, actions))

    src_nic = "6189cceb-c06e-461e-6d82-9b293494298b"
    dst_nic = "f5767dd3-5f8f-435a-7bfa-b50b5695f86a"
    facts = {
        src_nic: {"mac": "50:6b:8d:00:00:01", "ipv4": ["192.168.2.34"],
                  "ipv6": []},
        dst_nic: {"mac": "50:6b:8d:00:00:02", "ipv4": ["192.168.2.88"],
                  "ipv6": []},
    }
    src_report = endpoint_report(src_nic, facts, ["as-1"])
    if src_report.get("ipv4") != ["192.168.2.34"]:
        raise SystemExit("endpoint ipv4 was not reported")
    if src_report.get("address_sets") != ["as-1"]:
        raise SystemExit("endpoint address sets were not reported")
    endpoint_buf = io.StringIO()
    write_endpoint(endpoint_buf, "src", src_nic, facts, ["as-1"])
    if "192.168.2.34" not in endpoint_buf.getvalue():
        raise SystemExit("endpoint output has no dynamic IP")
    src_direction = directional_acls(
        [generic, allow, ip6], [src_set], "from-lport")
    if [rec["acl"] for rec in src_direction] != [ip6["acl"], allow["acl"],
                                                 generic["acl"]]:
        raise SystemExit("source outgoing ACLs not selected/sorted")
    if directional_acls([generic, allow, ip6], [dst_set], "to-lport"):
        raise SystemExit("destination incoming ACLs selected from source")
    acls_buf = io.StringIO()
    write_directional_acls(
        [generic, allow, ip6_specific], [src_set], [dst_set], {}, facts,
        src_nic, dst_nic, acls_buf)
    acls_text = acls_buf.getvalue()
    if "source outgoing acls=2" not in acls_text:
        raise SystemExit("source outgoing ACL list missing")
    if "destination incoming acls=1" not in acls_text:
        raise SystemExit("destination incoming ACL list missing")
    one_buf = io.StringIO()
    write_nic_acls(
        [generic, allow, ip6_specific], [src_set, dst_set], {}, facts,
        dst_nic, one_buf)
    one_text = one_buf.getvalue()
    if "incoming acls=1" not in one_text:
        raise SystemExit("single-NIC incoming ACL list missing")
    if "outgoing acls=2" not in one_text:
        raise SystemExit("single-NIC outgoing ACL list missing")

    src_as = "936e82d5-25dc-5efa-8fa1-dbe292f3ca93"
    dst_as = "9c44348d-1dcc-5e20-bd00-332ec3aa5c62"
    as_text = (
        "address_set_936e82d5_25dc_5efa_8fa1_dbe292f3ca93,192.168.2.34/32\n"
        "address_set_2aa2b511_a429_53ab_9ec5_657e02623f18,"
        "192.168.2.34/32 192.168.2.7/32\n"
        "address_set_dddddddd_4444_4444_8444_dddddddddddd,"
        "2001:db8::34/128 2001:db8::7/128\n"
        "address_set_eeeeeeee_5555_4555_8555_eeeeeeeeeeee\n"
        "port_group_54ac7ad0_1d90_561f_a5e6_8f324c78bed0_mac,"
        "50:6b:8d:02:23:57\n")
    parsed = parse_address_sets(as_text)
    if parsed.get(src_as) != ["192.168.2.34/32"]:
        raise SystemExit("address set parse: %s" % parsed)
    if parsed.get("dddddddd-4444-4444-8444-dddddddddddd") != [
            "2001:db8::34/128", "2001:db8::7/128"]:
        raise SystemExit("ipv6 address set parse: %s" % parsed)
    if parsed.get("eeeeeeee-5555-4555-8555-eeeeeeeeeeee") != []:
        raise SystemExit("empty address set parse: %s" % parsed)
    if "54ac7ad0-1d90-561f-a5e6-8f324c78bed0" in parsed:
        raise SystemExit("port group mac set parsed as address set")
    if not address_set_has_ip(["192.168.2.0/24"], "192.168.2.34"):
        raise SystemExit("address set cidr")
    if address_set_has_ip(["192.168.2.34/32"], "192.168.2.7"):
        raise SystemExit("address set excluded ip")
    if not address_set_has_ip(
            ["192.168.2.10-192.168.2.20"], "192.168.2.15"):
        raise SystemExit("address set range")
    if not address_set_has_ip(["2001:db8::1"], "2001:db8::1"):
        raise SystemExit("address set ipv6")
    allow_8000 = {
        "acl": "c0166395-604d-40b5-a874-be446b41ce4d",
        "priority": "1050", "direction": "to-lport", "action": "allow-related",
        "label": 98424,
        "match": (
            "ip4 && (ip4.src == $address_set_%s) && "
            "((ip.proto == 6 && (tcp.dst == 8000))) && "
            "outport == @port_group_%s && ip4.dst == $address_set_%s"
            % (src_as.replace("-", "_"), dst_set.replace("-", "_"),
               dst_as.replace("-", "_"))),
    }
    default_drop = {
        "acl": "d250bea6-da90-4e0b-9daa-39d09a5223dc",
        "priority": "1045", "direction": "to-lport", "action": "drop",
        "label": 229498,
        "match": (
            "ip4 && outport == @port_group_%s && ip4.dst == $address_set_%s"
            % (dst_set.replace("-", "_"), dst_as.replace("-", "_"))),
    }
    rows = [allow_8000, default_drop]
    _out, inc, verdict, sr, dr = traffic_verdict(
        rows, [], [dst_set], [src_as], [dst_as], "tcp", 8000,
        family="ip4", src_state="local", dst_state="local")
    if verdict != "allow" or not (inc or {}).get("acl", "").startswith("c0166395"):
        raise SystemExit("address-group source was not allowed: %s" % inc)
    if sr or dr:
        raise SystemExit("address-group endpoint was treated as remote")
    for proto, port in (("tcp", 9000), ("udp", 9000)):
        _out, inc, verdict, _sr, _dr = traffic_verdict(
            rows, [], [dst_set], [src_as], [dst_as], proto, port,
            family="ip4", src_state="local", dst_state="local")
        if verdict != "deny" or not (inc or {}).get("acl", "").startswith("d250bea6"):
            raise SystemExit(
                "address-group source %s/%s was not denied: %s" % (proto, port, inc))
    _out, inc, verdict, _sr, _dr = traffic_verdict(
        rows, [], [dst_set], [], [dst_as], "tcp", 8000,
        family="ip4", src_state="local", dst_state="local")
    if verdict != "deny":
        raise SystemExit("excluded address-group source was allowed")
    _out, inc, verdict, sr, _dr = traffic_verdict(
        rows, [], [dst_set], [], [dst_as], "tcp", 8000,
        family="ip4", src_state="remote", dst_state="local")
    if verdict != "deny" or not sr:
        raise SystemExit("remote source was not evaluated as remote")
    if endpoint_state({}, [], [], atlas_port=True) != "invalid":
        raise SystemExit("atlas port endpoint state")
    if endpoint_state({"mac": "aa"}, [], []) != "local":
        raise SystemExit("local endpoint state")
    if endpoint_state({}, [], []) != "remote":
        raise SystemExit("remote endpoint state")
    if endpoint_state({}, [], [src_as]) != "local":
        raise SystemExit("address-group endpoint state")

    port_set_names = {
        src_set: {"name": "test_app_policy"},
        dst_set: {"name": "test_db_policy"},
    }
    src6_as = "aaaaaaaa-6666-4666-8666-aaaaaaaaaaaa"
    dst6_as = "bbbbbbbb-6666-4666-8666-bbbbbbbbbbbb"
    table_address_sets = {
        src_as: ["192.168.2.34/32"],
        dst_as: ["192.168.2.88/32"],
        src6_as: ["2001:db8:2::34/128"],
        dst6_as: ["2001:db8:2::88/128"],
    }
    ipv6_acl = {
        "acl": "66666666-6666-4666-8666-666666666666",
        "priority": "1060", "direction": "to-lport",
        "action": "allow-related", "label": 42,
        "match": (
            "ip6 && (ip6.src == $address_set_%s) && ip.proto == 17 && "
            "udp.dst == {500, 4500} && outport == @port_group_%s && "
            "ip6.dst == $address_set_%s"
            % (src6_as.replace("-", "_"), dst_set.replace("-", "_"),
               dst6_as.replace("-", "_"))),
    }
    ipv6_row = acl_table_row(
        ipv6_acl, port_set_names, table_address_sets)
    if ipv6_row["priority"] != "1060":
        raise SystemExit("table priority missing: %s" % ipv6_row)
    if ipv6_row["port_set"] != "test_db_policy":
        raise SystemExit("table port-set name missing: %s" % ipv6_row)
    if ipv6_row["source"] != "2001:db8:2::34/128":
        raise SystemExit("table shortened IPv6 source: %s" % ipv6_row)
    if ipv6_row["destination"] != "2001:db8:2::88/128":
        raise SystemExit("table shortened IPv6 destination: %s" % ipv6_row)
    if ipv6_row["protocol"] != "udp":
        raise SystemExit("table IPv6 protocol: %s" % ipv6_row)
    if "dst 500,4500" not in ipv6_row["ports"]:
        raise SystemExit("table IPv6 ports: %s" % ipv6_row)
    icmp6_acl = {
        "acl": "77777777-7777-4777-8777-777777777777",
        "priority": "1065", "direction": "to-lport", "action": "drop",
        "label": 0,
        "match": (
            "ip6 && ip.proto == 58 && icmp6.type == 128 && "
            "outport == @port_group_%s" % dst_set.replace("-", "_")),
    }
    icmp6_row = acl_table_row(
        icmp6_acl, port_set_names, table_address_sets)
    if icmp6_row["protocol"] != "icmp6" or "type 128" not in icmp6_row["ports"]:
        raise SystemExit("table ICMPv6 parse: %s" % icmp6_row)
    icmp4_acl = {
        "acl": "88888888-8888-4888-8888-888888888888",
        "priority": "1065", "direction": "from-lport", "action": "drop",
        "label": 0,
        "match": (
            "inport == @port_group_%s && ip4 && icmp && icmp.type == 8"
            % src_set.replace("-", "_")),
    }
    icmp4_row = acl_table_row(
        icmp4_acl, port_set_names, table_address_sets)
    if icmp4_row["protocol"] != "icmp" or "type 8" not in icmp4_row["ports"]:
        raise SystemExit("table ICMPv4 parse: %s" % icmp4_row)
    generated_map = {
        src_set: {"ipv4": ZERO, "ipv6": src6_as},
    }
    generated_acl = {
        "acl": "99999999-9999-4999-8999-999999999999",
        "priority": "1070", "direction": "from-lport",
        "action": "allow-related", "label": 1,
        "match": (
            "inport == @port_group_%s && ip6 && ip6.src == "
            "$address_set_%s" % (
                src_set.replace("-", "_"), src_set.replace("-", "_"))),
    }
    generated_row = acl_table_row(
        generated_acl, port_set_names, table_address_sets, generated_map)
    if generated_row["source"] != "2001:db8:2::34/128":
        raise SystemExit("generated IPv6 address-set fallback: %s" % generated_row)
    both_acl = {
        "acl": "abababab-abab-4bab-8bab-abababababab",
        "priority": "1075", "direction": "to-lport", "action": "drop",
        "label": 2,
        "match": (
            "ip4 && (ip4.src == $address_set_%s) && "
            "ip4.src == $address_set_%s && outport == @port_group_%s"
            % (src_as.replace("-", "_"), dst_as.replace("-", "_"),
               dst_set.replace("-", "_"))),
    }
    both_row = acl_table_row(
        both_acl, port_set_names, table_address_sets)
    if " AND " not in both_row["source"]:
        raise SystemExit("table lost AND source semantics: %s" % both_row)
    if "192.168.2.34/32" not in both_row["source"]:
        raise SystemExit("table shortened IPv4 source: %s" % both_row)
    table_buf = io.StringIO()
    write_acl_tables(
        table_buf, [("IPv6 ACL", [ipv6_acl, icmp6_acl])],
        port_set_names, table_address_sets)
    table_text = table_buf.getvalue()
    if "Priority" not in table_text or "test_db_policy" not in table_text:
        raise SystemExit("table header or port-set name missing")
    if "Source IP" not in table_text or "Destination IP" not in table_text:
        raise SystemExit("table IP column headings missing")
    if "2001:db8:2::34/128" not in table_text:
        raise SystemExit("table output shortened IPv6 address")
    endpoint_buf = io.StringIO()
    write_acl_endpoints(endpoint_buf, [
        ("source", src_nic, facts),
        ("destination", dst_nic, facts),
    ])
    endpoint_text = endpoint_buf.getvalue()
    if "Source IP: 192.168.2.34" not in endpoint_text:
        raise SystemExit("source IP missing above table: %s" % endpoint_text)
    if "Destination IP: 192.168.2.88" not in endpoint_text:
        raise SystemExit("destination IP missing above table: %s" % endpoint_text)
    dual_facts = {
        src_nic: {"ipv4": ["192.168.2.34"],
                  "ipv6": ["2001:db8:2::34"]},
        dst_nic: {"ipv4": ["192.168.2.88"],
                  "ipv6": ["2001:db8:2::88"]},
    }
    dual_buf = io.StringIO()
    write_acl_endpoints(dual_buf, [
        ("source", src_nic, dual_facts),
        ("destination", dst_nic, dual_facts),
    ])
    dual_text = dual_buf.getvalue()
    if "2001:db8:2::34" not in dual_text or "2001:db8:2::88" not in dual_text:
        raise SystemExit("IPv6 endpoint IP missing above table: %s" % dual_text)
    if dual_text.find("Source IP:") > dual_text.find("Destination IP:"):
        raise SystemExit("endpoint IP order is wrong")
    for bad_src, bad_dst in (
            ("invalid", "local"), ("local", "invalid"), ("remote", "remote")):
        try:
            check_endpoint_states(src_set, dst_set, bad_src, bad_dst)
        except SystemExit:
            pass
        else:
            raise SystemExit("bad endpoint states produced a verdict")
    if not parse_args([]).all_acls:
        raise SystemExit("--all-acls should default to true")
    if parse_args(["--no-all-acls"]).all_acls:
        raise SystemExit("--no-all-acls did not disable the tables")
    concise_buf = io.StringIO()
    write_acl_group(
        concise_buf, "incoming", [allow], "host", include_details=False)
    if concise_buf.getvalue() != "incoming acls=1\n":
        raise SystemExit("concise ACL output leaked details: %s" % concise_buf.getvalue())
    detailed_buf = io.StringIO()
    write_acl_group(
        detailed_buf, "incoming", [allow], "host", include_details=True)
    if "OVN NB incoming:" not in detailed_buf.getvalue():
        raise SystemExit("detailed ACL output missing")
    print("self-test ok")


def parse_args(argv):
    import argparse
    parser = argparse.ArgumentParser(
        description="Show live NIC IPs and OVN ACLs; with both NICs, protocol, "
                    "and port, also print the traffic verdict.")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument(
        "--src", default="",
        help="source virtual_nic UUID; alone, list its incoming/outgoing ACLs")
    parser.add_argument(
        "--dst", default="",
        help="destination virtual_nic UUID; alone, list its "
             "incoming/outgoing ACLs")
    parser.add_argument(
        "--port", type=int, default=None,
        help="destination TCP/UDP port or ICMP type for verdict mode")
    parser.add_argument(
        "--proto", default="", help="tcp, udp, or icmp for verdict mode")
    parser.add_argument(
        "--all-acls", dest="all_acls", action="store_true", default=True,
        help="list every source from-lport ACL and destination to-lport ACL, "
             "then print the readable ACL table (default)")
    parser.add_argument(
        "--no-all-acls", dest="all_acls", action="store_false",
        help="omit the full source/destination ACL lists and the table")
    return parser.parse_args(argv)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    args = parse_args(argv)
    setup_logging()
    if args.self_test:
        self_test()
        return 0
    maybe_forward(argv)
    info = detect_platform()
    if not args.proto and args.port is None:
        if args.dst and not args.src:
            return nic_acl_main(info, args, "dst", args.dst)
        if args.src and not args.dst:
            return nic_acl_main(info, args, "src", args.src)
    return traffic_main(info, args)


if __name__ == "__main__":
    sys.exit(main())
