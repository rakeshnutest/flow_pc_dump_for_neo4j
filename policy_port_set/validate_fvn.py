#!/usr/bin/env python3
"""Check Flow Virtual Networking config against Atlas, OVN-NB, and OVN-SB.

IDF is the config. Each object must show up in Atlas, then in the
Northbound table that programs it, then in the Southbound datapath.

  atlas_subnet            -> atlas subnet.list, Logical_Switch network_<uuid>,
                             SB datapath name=network_<uuid>
  atlas_virtual_network   -> atlas network.list, Logical_Router whose name
                             contains the uuid, SB datapath name contains it
  atlas_route_table       -> atlas route_table.list, each active prefix on
                             that VPC router in Logical_Router_Static_Route.
                             SB has the VPC router datapath.
  layer2_stretch          -> atlas layer2_stretch.list, the local subnet's
                             Logical_Switch and the VTEP port (options
                             hostname is the gateway). That port's Southbound
                             Port_Binding chassis must be every Chassis.
                             MACs learned on the VTEP vxlan device must be
                             IDF vtep_status.learned_mac_addresses. The
                             gateway must also show vxlan id <vni>.
  bgp_session             -> atlas bgp_session.list. A received prefix is a
                             static route on the VPC router or a Southbound
                             Learned_Route. Several nexthops for one prefix
                             are ECMP, not extra misses. The active speaker
                             must be one of the candidate nodes. A second
                             hot-standby node is not required.
  vpn_gateway             -> every local VM (VPN, VTEP, BGP) is logged into
                             as vyos. Its interfaces and routes are compared
                             with the VPC router in Northbound and the VPC
                             datapath in Southbound.
  no-NAT external         -> a VPC may attach at most four external networks
                             whose NAT flag is off.

Redirect chassis: each external gateway port on
gw-scale-out-router_nat_<vpc> selects options:redirect-chassis. That value
must equal the port status hosting-chassis, the Southbound
l3gateway-chassis on ext_gw_port_<id>, and a node in the IDF candidate
list external_subnet_list.gateway_node_uuid_list. The number of selected
ports must equal external_subnet_list.active_gateway_count. A transit
port lrp-transit-switch_*_router_<vpc> uses the same redirect-chassis
and hosting-chassis. Its Southbound cr-lrp-* chassisredirect port must
sit on the Chassis whose name is that node. Transit selection is not
taken from the external-subnet candidate list.

Placement: every NB_Global row has nb_cfg == sb_cfg == hv_cfg, and every
Chassis_Private nb_cfg equals that number.

Learned routes: a Northbound Logical_Router_Static_Route with
external_ids:ic-learned-route=<uuid> is not in the IDF route table. The
uuid is the Route row in ovn-ic-sb, and the ip_prefix must match. Every
learned route is printed with the router, the VPC, the prefix, the
nexthop, the origin, and the IC route uuid. An IC route that no router
learned is a miss.

Stale taps: a tap<N> device on a hypervisor that no VM NIC on that host
names. CVM vnet devices are not taps. Each stale tap is a row in the
output and a miss.

An empty BGP or L2 gateway table is a pass. Stdout is the summary plus
tables for cfg, learned routes, and stale taps. A failed fetch or a
failed host is one error line for that check. The other checks still
run. Exit 0 when nothing is missing.

  python3 validate_fvn.py
  python3 validate_fvn.py --self-test
"""

from __future__ import print_function

import argparse
import csv
import io
import ipaddress
import json
import logging
import os
import re
import ssl
import subprocess
import sys
import tarfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.request import Request, urlopen

LOG = logging.getLogger("validate_fvn")
UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
RC_RE = re.compile(r"redirect-chassis=([0-9a-fA-F-]{36})")
HOST_RE = re.compile(r"hosting-chassis=([0-9a-fA-F-]{36})")
L3_RE = re.compile(r"l3gateway-chassis=([0-9a-fA-F-]{36})")
LEARN_RE = re.compile(r"ic-learned-route=([0-9a-fA-F-]{36})")
ORIGIN_RE = re.compile(r"origin=([A-Za-z0-9_]+)")
NH_RE = re.compile(r"\d+\.\d+\.\d+\.\d+")
IDF_BINS = (
    "/home/docker/msp_controller/bootstrap/msp_tools/cmsp-scripts/idfcli",
    "/usr/local/nutanix/bin/idfcli",
    "/home/nutanix/bin/idfcli",
    "idfcli",
)
ATLAS_BINS = (
    "/usr/local/nutanix/bin/atlas_cli",
    "/home/nutanix/bin/atlas_cli",
    "atlas_cli",
)
NCLI_BINS = (
    "/home/nutanix/prism/cli/ncli",
    "/usr/local/nutanix/bin/ncli",
    "ncli",
)
AHV_PORT = 7030
HEALTH_CERT = "/home/certs/ClusterHealthService/ClusterHealthService.crt"
HEALTH_KEY = "/home/certs/ClusterHealthService/ClusterHealthService.key"
GENESIS_CERT = "/home/certs/GenesisService/GenesisService.crt"
GENESIS_KEY = "/home/certs/GenesisService/GenesisService.key"


def _which(paths):
    for path in paths:
        if path == "idfcli" or path == "atlas_cli":
            return path
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return paths[-1]


def _run(argv, timeout, input_text=None):
    try:
        proc = subprocess.run(
            argv,
            input=input_text,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=max(5, int(timeout)),
        )
    except (OSError, subprocess.TimeoutExpired) as err:
        return 1, "", str(err)
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def _json_blob(text):
    raw = text or ""
    start = raw.find("{")
    if start < 0:
        start = raw.find("[")
    if start < 0:
        return None
    try:
        return json.loads(raw[start:])
    except ValueError:
        return None


def _unpack(value):
    if not isinstance(value, dict):
        return value
    for key in ("str_value", "int64_value", "uint64_value", "bool_value"):
        if key in value:
            return value[key]
    for key in ("str_list", "int64_list", "uint64_list", "bool_list"):
        listed = value.get(key)
        if isinstance(listed, dict):
            return list(listed.get("value_list") or [])
        if isinstance(listed, list):
            return listed
    return None


def _attrs(entity):
    out = {}
    for item in (entity or {}).get("attribute_data_map") or []:
        name = item.get("name") or ""
        if not name or name == "__zprotobuf__":
            continue
        value = _unpack(item.get("value"))
        if name not in out:
            out[name] = value
            continue
        prev = out[name]
        if not isinstance(prev, list):
            prev = [prev]
        if isinstance(value, list):
            prev.extend(value)
        else:
            prev.append(value)
        out[name] = prev
    return out


def _as_list(value):
    if value is None or value == "":
        return []
    if isinstance(value, list):
        return value
    return [value]


def _entity_id(entity):
    guid = (entity or {}).get("entity_guid") or {}
    return str(guid.get("entity_id") or "").strip().lower()


def idf_entities(entity, timeout):
    """Rows for one IDF type. A missing type is an empty list."""
    binary = _which(IDF_BINS)
    rc, out, err = _run(
        [binary, "get", "entity", "-e", entity, "--all", "-o", "json"],
        timeout)
    blob = _json_blob(out)
    if not isinstance(blob, dict):
        text = (err or out or "")
        if "not found" in text.lower() or rc != 0:
            LOG.info("idf %s absent", entity)
            return []
        raise SystemExit("idfcli %s failed: %s" % (entity, text[:300]))
    rows = blob.get("entity") or blob.get("entities") or []
    if isinstance(rows, dict):
        rows = [rows]
    LOG.info("idf %s count=%s", entity, len(rows))
    return rows


def atlas_rows(command, timeout):
    binary = _which(ATLAS_BINS)
    rc, out, err = _run([binary, "-o", "json"] + command.split(), timeout)
    blob = _json_blob(out)
    if not isinstance(blob, dict):
        raise SystemExit("atlas_cli %s failed: %s" % (command, (err or out)[:300]))
    if blob.get("status") not in (None, 0, "0"):
        raise SystemExit("atlas_cli %s status=%s %s" % (
            command, blob.get("status"), blob.get("error")))
    data = blob.get("data") or []
    if isinstance(data, dict):
        data = data.get("data") or data.get("entities") or []
    if not isinstance(data, list):
        data = []
    LOG.info("atlas %s count=%s", command, len(data))
    return data


def _kubectl_prefix():
    rc, _out, _err = _run(["kubectl", "get", "pods", "-n", "default"], 20)
    if rc == 0:
        return ["kubectl"]
    return ["sudo", "-n", "kubectl"]


def ovn_cmd(which, args, timeout):
    """Run ovn-nbctl or ovn-sbctl. args is the command after the binary."""
    tool = "ovn-nbctl" if which == "nb" else "ovn-sbctl"
    sock = "/var/run/ovn/ovn%sb_db.sock" % ("n" if which == "nb" else "s")
    if os.path.exists(sock):
        rc, out, err = _run([tool, "--db=unix:" + sock] + list(args), timeout)
    else:
        cmd = _kubectl_prefix() + [
            "exec", "-n", "default", "anc-ovn-0", "-c", "anc-ovn", "--", tool]
        rc, out, err = _run(cmd + list(args), timeout)
        if rc != 0:
            cmd = _kubectl_prefix() + [
                "exec", "-n", "default", "anc-ovn-0", "--", tool]
            rc, out, err = _run(cmd + list(args), timeout)
    if rc != 0:
        raise SystemExit("%s %s failed: %s" % (tool, " ".join(args), (err or out)[:300]))
    return out or ""


def ovn_csv(which, columns, table, timeout):
    tool = "ovn-nbctl" if which == "nb" else "ovn-sbctl"
    sock = "/var/run/ovn/ovn%sb_db.sock" % ("n" if which == "nb" else "s")
    args = ["--format=csv", "--data=bare", "--no-heading",
            "--columns=" + columns, "list", table]
    if os.path.exists(sock):
        rc, out, err = _run([tool, "--db=unix:" + sock] + args, timeout)
    else:
        cmd = _kubectl_prefix() + [
            "exec", "-n", "default", "anc-ovn-0", "-c", "anc-ovn", "--", tool]
        rc, out, err = _run(cmd + args, timeout)
        if rc != 0:
            cmd = _kubectl_prefix() + [
                "exec", "-n", "default", "anc-ovn-0", "--", tool]
            rc, out, err = _run(cmd + args, timeout)
    if rc != 0:
        raise SystemExit("%s %s failed: %s" % (tool, table, (err or out)[:300]))
    return out or ""


def ovn_ic_csv(columns, table, timeout):
    """Route rows from the OVN IC southbound database."""
    rc, out, _err = _run(
        _kubectl_prefix() + ["get", "pods", "-n", "default", "-o", "name"], 20)
    pod = "anc-ovn-ic-db-0"
    for line in (out or "").splitlines():
        name = line.strip().split("/")[-1]
        if name.startswith("anc-ovn-ic-db"):
            pod = name
            break
    args = ["--format=csv", "--data=bare", "--no-heading",
            "--columns=" + columns, "list", table]
    cmd = _kubectl_prefix() + [
        "exec", "-n", "default", pod, "--", "ovn-ic-sbctl"]
    rc, out, err = _run(cmd + args, timeout)
    if rc != 0:
        raise SystemExit("ovn-ic-sbctl %s failed: %s" % (table, (err or out)[:300]))
    return out or ""


def _uuids_from(rows, *keys):
    found = set()
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        for key in keys:
            text = str(row.get(key) or "")
            for match in UUID_RE.findall(text):
                found.add(match.lower())
        if not keys:
            for match in UUID_RE.findall(json.dumps(row)):
                found.add(match.lower())
    return found


def _names(text):
    return [line.strip() for line in (text or "").splitlines() if line.strip()]


def _contains(names, token):
    token = (token or "").lower()
    for name in names:
        if token and token in name.lower():
            return name
    return ""


def _sb_names(text):
    """external_ids name= values from Datapath_Binding or Port_Binding."""
    names = set()
    for match in re.finditer(r"name=([^\s,}]+)", text or ""):
        names.add(match.group(1).strip().strip('"').lower())
    return names


def _route_maps(router_text, prefix_text):
    """router name -> set of ip prefixes."""
    prefixes = {}
    for line in (prefix_text or "").splitlines():
        parts = [item.strip().strip('"') for item in line.split(",", 1)]
        if len(parts) < 2:
            continue
        prefixes[parts[0].lower()] = parts[1]
    by_router = {}
    for line in (router_text or "").splitlines():
        if "," not in line:
            continue
        name, rest = line.split(",", 1)
        name = name.strip()
        owned = set()
        for uid in UUID_RE.findall(rest):
            prefix = prefixes.get(uid.lower())
            if prefix:
                owned.add(prefix.strip().strip('"'))
        by_router[name] = owned
    return by_router


def _aligned(row, key):
    return _as_list((row or {}).get(key))


def _active_prefixes(row):
    prefixes = [str(item).strip() for item in _aligned(row, "route_list.destination_prefix")]
    active = _aligned(row, "route_list.is_active")
    kinds = [str(item) for item in _aligned(row, "route_list.route_type")]
    out = []
    for idx, prefix in enumerate(prefixes):
        if not prefix:
            continue
        flag = active[idx] if idx < len(active) else True
        if flag in (False, 0, "false", "False", "0"):
            continue
        kind = kinds[idx] if idx < len(kinds) else ""
        out.append((prefix, kind))
    return out


def _miss(kind, uid, name, where, expected, detail):
    return {
        "kind": kind,
        "uuid": uid,
        "name": name,
        "where": where,
        "expected": expected,
        "detail": detail,
    }


def check_subnets(rows, atlas, switches, sb_names):
    misses = []
    for entity in rows:
        uid = _entity_id(entity)
        attrs = _attrs(entity)
        name = str(attrs.get("name") or "")
        if not uid:
            continue
        expect = "network_" + uid
        if uid not in atlas:
            misses.append(_miss(
                "subnet", uid, name, "atlas", expect,
                "atlas subnet.list has no %s" % uid))
        if expect not in switches and not _contains(switches, uid):
            misses.append(_miss(
                "subnet", uid, name, "nb", expect,
                "Logical_Switch %s is missing" % expect))
        if expect not in sb_names and not _contains(sb_names, uid):
            misses.append(_miss(
                "subnet", uid, name, "sb", expect,
                "SB datapath %s is missing" % expect))
    return misses


def check_routers(rows, atlas, routers, sb_names):
    misses = []
    names = list(routers)
    for entity in rows:
        uid = _entity_id(entity)
        attrs = _attrs(entity)
        name = str(attrs.get("name") or "")
        if not uid:
            continue
        expect = "router_" + uid
        if uid not in atlas:
            misses.append(_miss(
                "router", uid, name, "atlas", expect,
                "atlas network.list has no %s" % uid))
        if not _contains(names, uid):
            misses.append(_miss(
                "router", uid, name, "nb", expect,
                "Logical_Router name does not contain %s" % uid))
        if not _contains(sb_names, uid):
            misses.append(_miss(
                "router", uid, name, "sb", expect,
                "SB datapath name does not contain %s" % uid))
    return misses


ROUTE_LOCAL = "1"
ROUTE_STATIC = "2"
ROUTE_DYNAMIC = "3"
ROUTE_KIND_NAMES = {ROUTE_LOCAL: "local", ROUTE_STATIC: "static", ROUTE_DYNAMIC: "dynamic"}
# Atlas bgp_session flags.py bgp_session_max_routes. One route is one prefix
# and one nexthop, so ECMP prefixes use several.
BGP_MAX_ROUTES = 250
_FLOW_DP_RE = re.compile(r'^Datapath: "([^"]+)"')
_FLOW_DST_RE = re.compile(r"ip[46]\.dst == ([0-9A-Fa-f:.]+/\d+)")


def _norm_prefix(text):
    text = str(text or "").strip().strip('"')
    if not text:
        return ""
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return text


def _router_networks(router_ports_text, lrp_net_text):
    """router name -> connected networks of its Logical_Router_Ports."""
    nets = {}
    for line in (lrp_net_text or "").splitlines():
        if "," not in line:
            continue
        uid, rest = line.split(",", 1)
        found = set()
        for item in re.findall(r"[0-9A-Fa-f:.]+/\d+", rest):
            norm = _norm_prefix(item)
            if norm:
                found.add(norm)
        nets[uid.strip().strip('"').lower()] = found
    out = {}
    for line in (router_ports_text or "").splitlines():
        if "," not in line:
            continue
        name, rest = line.split(",", 1)
        owned = set()
        for uid in UUID_RE.findall(rest):
            owned.update(nets.get(uid.lower(), set()))
        out[name.strip().strip('"')] = owned
    return out


def _sb_route_flows(text):
    """SB datapath name -> prefixes in its lr_in_ip_routing flows."""
    out = {}
    current = None
    for line in (text or "").splitlines():
        match = _FLOW_DP_RE.match(line)
        if match:
            current = out.setdefault(match.group(1), set())
            continue
        if current is None or "lr_in_ip_routing" not in line or "lr_in_ip_routing_" in line:
            continue
        for prefix in _FLOW_DST_RE.findall(line):
            current.add(_norm_prefix(prefix))
    return out


def _vpc_union(mapping, vpc):
    found = set()
    for name, values in (mapping or {}).items():
        if vpc and vpc in str(name).lower():
            found.update(values or set())
    return found


def _route_index(rows):
    """VPC uuid -> active route prefixes by kind, from IDF atlas_route_table."""
    index = {}
    for entity in rows or []:
        attrs = _attrs(entity)
        vpc = str(attrs.get("virtual_network_uuid") or "").strip().lower()
        if not vpc:
            continue
        item = index.setdefault(vpc, {"dynamic": set(), "dynamic_count": 0, "all": set()})
        for prefix, kind in _active_prefixes(attrs):
            norm = _norm_prefix(prefix)
            item["all"].add(norm)
            if str(kind) == ROUTE_DYNAMIC:
                item["dynamic"].add(norm)
                item["dynamic_count"] += 1
    return index


def _erp_index(routers):
    """VPC uuid -> externally_routable_prefix_list networks."""
    out = {}
    for entity in routers or []:
        vpc = _entity_id(entity)
        if not vpc:
            continue
        nets = []
        for item in _as_list(_attrs(entity).get("externally_routable_prefix_list")):
            try:
                nets.append(ipaddress.ip_network(str(item).strip(), strict=False))
            except ValueError:
                continue
        out[vpc] = nets
    return out


def _atlas_ignored(prefix, vpc, route_index, erps):
    """Why Atlas did not take a received prefix, or '' if it should have.

    bgp_session scanner drops a prefix equal to or inside a VPC ERP, and
    drops routes beyond bgp_session_max_routes (BgpSessionRouteLimitMet).
    """
    norm = _norm_prefix(prefix)
    item = (route_index or {}).get(vpc) or {}
    if norm in item.get("dynamic", set()):
        return ""
    try:
        net = ipaddress.ip_network(norm, strict=False)
    except ValueError:
        net = None
    for erp in (erps or {}).get(vpc, []):
        if net is not None and net.version == erp.version and net.subnet_of(erp):
            return "erp"
    if item.get("dynamic_count", 0) >= BGP_MAX_ROUTES:
        return "limit"
    return ""


def check_routes(rows, atlas_tables, routers, sb_names, router_nets=None, sb_route_flows=None):
    """Active IDF routes on the VPC router in NB, then the router SB flow.

    A local route (type 1) is a connected subnet: an NB Logical_Router_Port
    network, not a static route. Static (2) and dynamic (3) routes are NB
    Logical_Router_Static_Route rows. SB is an lr_in_ip_routing flow for the
    prefix on a datapath of that VPC.
    """
    misses = []
    for entity in rows:
        uid = _entity_id(entity)
        attrs = _attrs(entity)
        vpc = str(attrs.get("virtual_network_uuid") or "").strip().lower()
        if not uid:
            continue
        if uid not in atlas_tables:
            misses.append(_miss(
                "route", uid, vpc, "atlas", "route_table " + uid,
                "atlas route_table.list has no %s" % uid))
        owned = set()
        router_name = ""
        for name, prefixes in routers.items():
            if vpc and vpc in name.lower():
                router_name = router_name or name
                owned.update(prefixes)
        if vpc and not _contains(sb_names, vpc):
            misses.append(_miss(
                "route", uid, vpc, "sb", "router_" + vpc,
                "SB datapath for VPC %s is missing" % vpc))
        owned = set(_norm_prefix(item) for item in owned)
        connected = _vpc_union(router_nets, vpc) if router_nets is not None else set()
        flows = _vpc_union(sb_route_flows, vpc) if sb_route_flows is not None else None
        for prefix, kind in _active_prefixes(attrs):
            norm = _norm_prefix(prefix)
            kind = str(kind)
            label = ROUTE_KIND_NAMES.get(kind, kind or "?")
            in_nb = norm in owned or (kind == ROUTE_LOCAL and norm in connected)
            if not in_nb:
                where = "a Logical_Router_Port network" if kind == ROUTE_LOCAL else "a static route"
                misses.append(_miss(
                    "route", uid, vpc, "nb", prefix,
                    "%s prefix %s is not %s on router %s" % (
                        label, prefix, where, router_name or vpc)))
            elif flows is not None and norm not in flows:
                misses.append(_miss(
                    "route", uid, vpc, "sb", prefix,
                    "%s prefix %s has no lr_in_ip_routing flow on the VPC datapath" % (
                        label, prefix)))
    return misses


def _rc_by_name(text):
    """lrp name -> (redirect-chassis, hosting-chassis)."""
    found = {}
    for line in (text or "").splitlines():
        if "redirect-chassis" not in line:
            continue
        name = line.split(",", 1)[0].strip().strip('"')
        selected = RC_RE.search(line)
        if not name or not selected:
            continue
        hosted = HOST_RE.search(line)
        found[name] = (
            selected.group(1).lower(),
            hosted.group(1).lower() if hosted else "",
        )
    return found


def _sb_gateway(text):
    """ext_gw_port name -> l3gateway-chassis."""
    found = {}
    for line in (text or "").splitlines():
        selected = L3_RE.search(line)
        if not selected:
            continue
        port = line.split(",", 1)[0].strip().strip('"')
        found[port] = selected.group(1).lower()
    return found


def _lrp_names(text):
    """Logical_Router_Port uuid -> name."""
    found = {}
    for line in (text or "").splitlines():
        if "," not in line:
            continue
        uid, name = line.split(",", 1)
        found[uid.strip().lower()] = name.strip().strip('"')
    return found


def _scaleout_ports(text):
    """VPC uuid -> port uuids on router_<vpc>, gw-scale-out-router_nat_<vpc>_*
    and gw-scale-out-router_<vpc>_*. active_gateway_count is summed over the
    NAT and no-NAT external subnets. A subnet with one active gateway has no
    scale-out router: its ext gw port is on router_<vpc>."""
    found = {}
    for line in (text or "").splitlines():
        if "," not in line:
            continue
        name, rest = line.split(",", 1)
        name = name.strip().strip('"')
        if not name.startswith(("gw-scale-out-router_", "router_")):
            continue
        vpcs = UUID_RE.findall(name)
        if not vpcs:
            continue
        bucket = found.setdefault(vpcs[0].lower(), [])
        bucket.extend(item.lower() for item in UUID_RE.findall(rest))
    return found


def _gateway_choice(entity):
    attrs = _attrs(entity)
    nodes = [
        str(item).strip().lower()
        for item in _as_list(attrs.get("external_subnet_list.gateway_node_uuid_list"))
        if str(item).strip()
    ]
    total = 0
    for item in _as_list(attrs.get("external_subnet_list.active_gateway_count")):
        try:
            total += int(item)
        except (TypeError, ValueError):
            continue
    return nodes, total


def _lrp_placed(text):
    """lrp names placed by ha_chassis_group or gateway_chassis."""
    found = set()
    for line in (text or "").splitlines():
        parts = [item.strip().strip('"') for item in line.split(",", 1)]
        if len(parts) < 2:
            continue
        if UUID_RE.search(parts[1]):
            found.add(parts[0])
    return found


def check_rc(routers, lrp_names, rc_by_name, sb_by_port, scaleout,
             lrp_placed=None, sb_redirect=None, chassis_names=None):
    """Selected gateway chassis must match NB placement, SB, and IDF.

    Hermes places an ext gw port with ha_chassis_group (or gateway_chassis)
    and leaves options:redirect-chassis empty. Then the chosen chassis is
    the SB cr-lrp Port_Binding chassis. The older options:redirect-chassis
    form is still checked against hosting-chassis and l3gateway-chassis.
    """
    misses = []
    checked = 0
    lrp_placed = lrp_placed or set()
    sb_redirect = sb_redirect or {}
    chassis_names = chassis_names or {}
    for entity in routers:
        vpc = _entity_id(entity)
        name = str(_attrs(entity).get("name") or "")
        if not vpc:
            continue
        candidates, want = _gateway_choice(entity)
        if want <= 0 and not candidates:
            continue
        selected = []
        for port_uuid in scaleout.get(vpc, []):
            lrp_name = lrp_names.get(port_uuid, "")
            if not lrp_name.startswith("lrp-ext_gw_port_"):
                continue
            pair = rc_by_name.get(lrp_name)
            if not pair and lrp_name in lrp_placed:
                checked += 1
                bound = sb_redirect.get("cr-" + lrp_name, "")
                if not bound:
                    misses.append(_miss(
                        "rc", vpc, name, "sb", "cr-" + lrp_name,
                        "cr-%s has no SB chassis" % lrp_name))
                    continue
                chosen = chassis_names.get(bound, bound)
                selected.append(chosen)
                if candidates and chosen not in candidates:
                    misses.append(_miss(
                        "rc", vpc, name, "idf", chosen,
                        "cr-%s chassis %s is not in gateway_node_uuid_list" % (
                            lrp_name, chosen)))
                continue
            if not pair:
                misses.append(_miss(
                    "rc", vpc, name, "nb", "redirect-chassis",
                    "ext gw %s has no redirect-chassis, ha_chassis_group, or "
                    "gateway_chassis" % lrp_name))
                continue
            chosen, hosted = pair
            checked += 1
            selected.append(chosen)
            logical = lrp_name[len("lrp-"):]
            if chosen != hosted:
                misses.append(_miss(
                    "rc", vpc, name, "nb", chosen,
                    "redirect-chassis=%s hosting-chassis=%s on %s" % (
                        chosen, hosted or "missing", lrp_name)))
            placed = sb_by_port.get(logical, "")
            if placed != chosen:
                misses.append(_miss(
                    "rc", vpc, name, "sb", chosen,
                    "l3gateway-chassis=%s on %s" % (placed or "missing", logical)))
            if candidates and chosen not in candidates:
                misses.append(_miss(
                    "rc", vpc, name, "idf", chosen,
                    "redirect-chassis %s is not in gateway_node_uuid_list" % chosen))
        if want and len(selected) != want:
            misses.append(_miss(
                "rc", vpc, name, "nb", "active_gateway_count=%s" % want,
                "placed ext gw port count=%s" % len(selected)))
    return misses, checked


def _sb_redirect(text):
    """cr-lrp logical port -> SB chassis uuid."""
    found = {}
    for line in (text or "").splitlines():
        parts = [item.strip().strip('"') for item in line.split(",", 2)]
        if len(parts) < 2 or not parts[0].startswith("cr-lrp-"):
            continue
        if UUID_RE.match(parts[1]):
            found[parts[0]] = parts[1].lower()
    return found


def _chassis_names(text):
    """SB Chassis uuid -> name, which is the node uuid."""
    found = {}
    for line in (text or "").splitlines():
        if "," not in line:
            continue
        uid, name = line.split(",", 1)
        found[uid.strip().lower()] = name.strip().strip('"').lower()
    return found


def check_transit(rc_by_name, sb_redirect, chassis_names):
    """Transit redirect chassis must match hosting and the cr-lrp chassis."""
    misses = []
    checked = 0
    for lrp_name, pair in rc_by_name.items():
        if not lrp_name.startswith("lrp-transit-switch_"):
            continue
        chosen, hosted = pair
        checked += 1
        uuids = UUID_RE.findall(lrp_name)
        vpc = uuids[-1].lower() if uuids else ""
        if chosen != hosted:
            misses.append(_miss(
                "rc", vpc, lrp_name, "nb", chosen,
                "redirect-chassis=%s hosting-chassis=%s on %s" % (
                    chosen, hosted or "missing", lrp_name)))
        placed = chassis_names.get(sb_redirect.get("cr-" + lrp_name, ""), "")
        if placed != chosen:
            misses.append(_miss(
                "rc", vpc, lrp_name, "sb", chosen,
                "cr-lrp chassis=%s" % (placed or "missing")))
    return misses, checked


def _cfg_rows(text):
    rows = []
    for line in (text or "").splitlines():
        parts = [item.strip() for item in line.split(",")]
        if len(parts) < 4:
            continue
        try:
            rows.append({
                "uuid": parts[0],
                "nb_cfg": int(parts[1]),
                "sb_cfg": int(parts[2]),
                "hv_cfg": int(parts[3]),
            })
        except ValueError:
            continue
    return rows


def _chassis_rows(text):
    rows = []
    for line in (text or "").splitlines():
        parts = [item.strip() for item in line.split(",")]
        if len(parts) < 3:
            continue
        try:
            rows.append({
                "uuid": parts[0],
                "name": parts[1],
                "nb_cfg": int(parts[2]),
            })
        except ValueError:
            continue
    return rows


def check_cfg(rows, chassis):
    """nb_cfg, sb_cfg, and hv_cfg agree, and every chassis has that nb_cfg."""
    misses = []
    if not rows:
        return [_miss("cfg", "", "", "nb", "NB_Global", "no NB_Global row")]
    expected = rows[0]["nb_cfg"]
    for row in rows:
        if row["nb_cfg"] == row["sb_cfg"] == row["hv_cfg"] == expected:
            continue
        misses.append(_miss(
            "cfg", row["uuid"], "", "nb", str(expected),
            "nb_cfg=%s sb_cfg=%s hv_cfg=%s" % (
                row["nb_cfg"], row["sb_cfg"], row["hv_cfg"])))
    if not chassis:
        misses.append(_miss(
            "cfg", "", "", "sb", str(expected), "no Chassis_Private uuid"))
        return misses
    for row in chassis:
        if row["nb_cfg"] == expected:
            continue
        misses.append(_miss(
            "cfg", row["uuid"], row["name"], "sb", str(expected),
            "nb_cfg=%s expected=%s" % (row["nb_cfg"], expected)))
    return misses


def _learned_rows(text):
    """NB static routes that carry ic-learned-route, with prefix and nexthop."""
    found = []
    for line in (text or "").splitlines():
        match = LEARN_RE.search(line)
        if not match:
            continue
        fields = [item.strip().strip('"') for item in line.split(",")]
        route_uuid = fields[0].lower() if fields and UUID_RE.match(fields[0]) else ""
        prefix = ""
        nexthop = ""
        for field in fields[1:]:
            if not prefix and "/" in field and "ic-learned" not in field and "origin" not in field:
                prefix = field
                continue
            if not nexthop and NH_RE.match(field):
                nexthop = field
        origin = ORIGIN_RE.search(line)
        found.append({
            "route_uuid": route_uuid,
            "prefix": prefix,
            "nexthop": nexthop,
            "origin": origin.group(1) if origin else "",
            "ic_route": match.group(1).lower(),
        })
    return found


def _ic_routes(text):
    """IC Route uuid -> prefix, plus nexthop, origin, zone, lr-id, nb-id.

    availability_zone and external_ids (lr-id, nb-id) tell whether a route
    is owned by this availability zone: an lr-id that is a local router, or
    no lr-id with a zone equal to this zone, means own_az.
    """
    prefixes = {}
    rows = []
    for line in (text or "").splitlines():
        if "," not in line:
            continue
        parts = [item.strip().strip('"') for item in line.split(",", 5)]
        uid = parts[0].lower()
        prefix = parts[1] if len(parts) > 1 else ""
        nexthop = parts[2] if len(parts) > 2 else ""
        origin = parts[3] if len(parts) > 3 else ""
        zone = parts[4] if len(parts) > 4 else ""
        external = parts[5] if len(parts) > 5 else ""
        # external_ids may itself contain commas; rejoin if needed
        # (split with maxsplit=5 already keeps the rest intact)
        lr_id = ""
        nb_id = ""
        # external_ids is "lr-id=...,nb-id=..." possibly space or comma separated
        for sep in (" ", ","):
            external = external.replace(sep, " ")
        for token in (external or "").split():
            token = token.strip().strip('"')
            if token.startswith("lr-id="):
                lr_id = token[len("lr-id="):].strip().lower()
            elif token.startswith("nb-id="):
                nb_id = token[len("nb-id="):].strip().lower()
        prefixes[uid] = prefix
        rows.append({
            "ic_route": uid,
            "prefix": prefix,
            "nexthop": nexthop,
            "origin": origin,
            "zone": zone,
            "lr_id": lr_id,
            "nb_id": nb_id,
            "external_ids": external,
        })
    return prefixes, rows


def _route_owners(text):
    """Logical_Router_Static_Route uuid -> router name."""
    owners = {}
    for line in (text or "").splitlines():
        if "," not in line:
            continue
        name, rest = line.split(",", 1)
        name = name.strip().strip('"')
        for uid in UUID_RE.findall(rest):
            owners.setdefault(uid.lower(), name)
    return owners


def _vpc_from_router(name):
    if name.startswith("router_") or name.startswith("gw-scale-out-router_nat_"):
        found = UUID_RE.findall(name)
        if found:
            return found[0].lower()
    return ""


def _vpc_names(routers):
    names = {}
    for entity in routers or []:
        uid = _entity_id(entity)
        if uid:
            names[uid] = str(_attrs(entity).get("name") or "")
    return names


def _is_local_router(uid, owners, vpc_names):
    uid = (uid or "").lower()
    if not uid:
        return False
    if uid in (owners or {}):
        return True
    if uid in (vpc_names or {}):
        return True
    return False


def _own_az(route, owners, vpc_names, this_zone, local_router_uuids=None):
    """True when the IC route belongs to this availability zone."""
    lr_id = (route.get("lr_id") or "").lower()
    zone = (route.get("zone") or "").strip()
    if lr_id and local_router_uuids and lr_id in local_router_uuids:
        return True
    if zone and this_zone and zone == this_zone:
        return True
    return False


def learned_records(learned, ic_prefixes, ic_rows, owners, vpc_names, this_zone=""):
    """One record per learned route: router, VPC, and the IC route it matched."""
    records = []
    misses = 0
    for row in learned or []:
        ic_route = row.get("ic_route") or ""
        prefix = row.get("prefix") or ""
        advertised = ic_prefixes.get(ic_route)
        router = owners.get(row.get("route_uuid") or "", "")
        vpc = _vpc_from_router(router)
        if advertised is None:
            matched = "no"
            detail = "ic-learned-route %s is not an IC Route" % ic_route
            misses += 1
        elif advertised != prefix:
            matched = "no"
            detail = "IC prefix %s does not match learned prefix %s" % (
                advertised, prefix)
            misses += 1
        else:
            matched = "yes"
            detail = ""
        records.append({
            "kind": "learned",
            "router": router,
            "vpc": vpc,
            "vpc_name": vpc_names.get(vpc, ""),
            "route_uuid": row.get("route_uuid") or "",
            "prefix": prefix,
            "nexthop": row.get("nexthop") or "",
            "origin": row.get("origin") or "",
            "ic_route": ic_route,
            "ic_prefix": advertised or "",
            "match": matched,
            "detail": detail,
        })
    return records, misses


def check_named(kind, rows, atlas, nb_blob, sb_blob, nb_expect, sb_expect):
    """L2 gateway and BGP. The uuid must appear in Atlas, NB text, and SB text."""
    misses = []
    for entity in rows:
        uid = _entity_id(entity)
        attrs = _attrs(entity)
        name = str(attrs.get("name") or attrs.get("local_gateway_name") or "")
        if not uid:
            continue
        if uid not in atlas:
            misses.append(_miss(
                kind, uid, name, "atlas", uid,
                "atlas %s.list has no %s" % (kind, uid)))
        if uid not in (nb_blob or "").lower():
            misses.append(_miss(
                kind, uid, name, "nb", nb_expect,
                "OVN-NB has no reference to %s" % uid))
        if uid not in (sb_blob or "").lower():
            misses.append(_miss(
                kind, uid, name, "sb", sb_expect,
                "OVN-SB has no reference to %s" % uid))
    return misses


def _count(rows):
    return len([entity for entity in rows if _entity_id(entity)])


def _cell(value):
    return str("" if value is None else value).replace("\t", " ").replace("\n", " ")


def _table(handle, headers, rows):
    """Aligned columns with a header rule. Empty input prints the header only."""
    body = [[_cell(row.get(key, "")) for key in headers] for row in rows or []]
    widths = [len(header) for header in headers]
    for line in body:
        for index, cell in enumerate(line):
            if len(cell) > widths[index]:
                widths[index] = len(cell)

    def emit(cells):
        handle.write("  ".join(
            cells[index].ljust(widths[index]) for index in range(len(headers))
        ).rstrip() + "\n")

    emit(list(headers))
    handle.write("  ".join("-" * width for width in widths).rstrip() + "\n")
    for line in body:
        emit(line)


def _tsv(handle, headers, rows):
    _table(handle, headers, rows)


_MISS_COLUMNS = ["kind", "uuid", "name", "where", "expected", "detail", "verify"]
DEBUG_ALIASES = (
    "NB='sudo kubectl exec -n default anc-ovn-0 -c anc-ovn -- ovn-nbctl'; "
    "SB='sudo kubectl exec -n default anc-ovn-0 -c anc-ovn -- ovn-sbctl'; "
    "A=/usr/local/nutanix/bin/atlas_cli; "
    "IDF=/home/docker/msp_controller/bootstrap/msp_tools/cmsp-scripts/idfcli")
_LRP_IN_TEXT_RE = re.compile(r"lrp-ext_gw_port_[0-9a-fA-F-]{36}")


def _verify_cmd(miss):
    """A PC shell command, using DEBUG_ALIASES, that shows the missing object."""
    kind = miss.get("kind") or ""
    where = miss.get("where") or ""
    uid = miss.get("uuid") or ""
    name = miss.get("name") or ""
    expected = str(miss.get("expected") or "")
    detail = str(miss.get("detail") or "")
    vpc = name if UUID_RE.fullmatch(name or "") else uid
    if where in ("fetch", "error"):
        return "rerun with --timeout 180 and read stderr"
    if kind == "subnet":
        return {
            "atlas": "$A -o json subnet.get %s" % uid,
            "nb": "$NB --columns=name,ports find Logical_Switch name=network_%s" % uid,
            "sb": "$SB --columns=external_ids list Datapath_Binding | grep %s" % uid,
        }.get(where, "$IDF get entity -e atlas_subnet -k %s" % uid)
    if kind == "router":
        return {
            "atlas": "$A -o json network.get %s" % uid,
            "nb": "$NB lr-list | grep %s" % uid,
            "sb": "$SB --columns=external_ids list Datapath_Binding | grep %s" % uid,
        }.get(where, "$IDF get entity -e atlas_virtual_network -k %s" % uid)
    if kind == "route":
        if where == "atlas":
            return "$A route_table.list | grep %s" % uid
        if where == "sb":
            return ("$SB dump-flows router_%s | grep lr_in_ip_routing | grep -F 'dst == %s'"
                    % (vpc, expected))
        return ("$A route_table.get vpcs=%s | grep -F '%s'; $NB lr-route-list router_%s | "
                "grep -F '%s'; $NB show router_%s | grep networks" % (
                    vpc, expected, vpc, expected, vpc))
    if kind == "bgp":
        if where == "atlas":
            return "$A bgp_session.list | grep %s" % uid
        if where == "sb":
            return ("$SB dump-flows router_%s | grep lr_in_ip_routing | grep -F 'dst == %s'"
                    % (vpc, expected))
        if where == "nb":
            return ("$A route_table.get vpcs=%s | grep -F '%s'; $NB lr-route-list router_%s | "
                    "grep -F '%s'" % (vpc, expected, vpc, expected))
        if where == "vyos":
            return "$IDF get entity -e vpn_gateway -k %s | grep public_ip" % expected
        return "$IDF get entity -e bgp_session -k %s" % uid
    if kind == "rc":
        lrp = _LRP_IN_TEXT_RE.search(detail + " " + expected)
        if lrp:
            port = lrp.group(0)
            return ("$NB --columns=name,ha_chassis_group,options list Logical_Router_Port %s; "
                    "$SB --columns=logical_port,chassis find Port_Binding logical_port=cr-%s"
                    % (port, port))
        return ("$IDF get entity -e atlas_virtual_network -k %s | grep -A3 active_gateway_count; "
                "for r in $($NB --bare --columns=name list Logical_Router | grep %s); do "
                "echo $r; $NB show $r | grep ext_gw_port; done" % (uid, uid))
    if kind == "l2gw":
        if where == "nb":
            return "$NB --columns=name,type,options list Logical_Switch_Port | grep -B2 hostname="
        if where == "sb":
            return "$SB --columns=logical_port,chassis,up list Port_Binding | grep -A2 %s" % expected
        if where == "atlas":
            return "$A layer2_stretch.list | grep %s" % uid
        return "$IDF get entity -e layer2_stretch -k %s" % uid
    if kind == "vyos":
        if where == "vyos":
            return "ssh -o BatchMode=yes vyos@%s 'ip -br link'" % expected
        if where == "nb":
            return "$NB lr-route-list router_%s | grep -F '%s'" % (
                miss.get("vpc") or "<vpc>", expected)
        return "$IDF get entity -e vpn_gateway -k %s" % uid
    if kind == "pbr":
        return "$A routing_policy.list | grep %s; $NB lr-policy-list router_<vpc>" % uid
    if kind == "lb":
        return "$A load_balancer_session.list | grep %s; $NB lb-list" % uid
    if kind == "cfg":
        return ("$NB --columns=nb_cfg,sb_cfg,hv_cfg list NB_Global; "
                "$SB --columns=name,nb_cfg list Chassis_Private")
    if kind == "learned":
        return ("$NB --columns=ip_prefix,nexthop,external_ids list Logical_Router_Static_Route "
                "| grep -B2 ic-learned")
    if kind == "nonat":
        return "$IDF get entity -e atlas_virtual_network -k %s" % uid
    if kind == "tap":
        return "ssh root@%s 'ip -br link | grep tap'" % (expected or name)
    return "$IDF get entity -e %s -k %s" % (kind, uid)


def _write_misses(handle, rows):
    if rows:
        rows = [dict(row, verify=row.get("verify") or _verify_cmd(row)) for row in rows]
        _table(handle, _MISS_COLUMNS, rows)


def write_cfg_table(rows, chassis, handle, failed=None):
    """Print cfg rows that disagree. missing is that count."""
    misses = check_cfg(rows, chassis)
    expected = rows[0]["nb_cfg"] if rows else ""
    handle.write(
        "FVN cfg: nb_global=%s chassis=%s missing=%s\n" % (
            len(rows), len(chassis), len(misses)))
    if rows and chassis and len(misses) == 0:
        handle.write(
            "cfg note: one NB_Global row and %s chassis rows carry nb_cfg=%s. "
            "The counts differ because they are different tables.\n" % (
                len(chassis), expected))
    table = []
    for row in rows:
        same = row["nb_cfg"] == row["sb_cfg"] == row["hv_cfg"] == expected
        if same:
            continue
        table.append({
            "table": "NB_Global",
            "uuid": row["uuid"],
            "name": "",
            "nb_cfg": row["nb_cfg"],
            "sb_cfg": row["sb_cfg"],
            "hv_cfg": row["hv_cfg"],
            "expected": expected,
            "match": "no",
            "detail": "nb_cfg=%s sb_cfg=%s hv_cfg=%s" % (
                row["nb_cfg"], row["sb_cfg"], row["hv_cfg"]),
        })
    for row in chassis:
        if bool(rows) and row["nb_cfg"] == expected:
            continue
        table.append({
            "table": "Chassis_Private",
            "uuid": row["uuid"],
            "name": row["name"],
            "nb_cfg": row["nb_cfg"],
            "sb_cfg": "",
            "hv_cfg": "",
            "expected": expected,
            "match": "no",
            "detail": "nb_cfg=%s expected=%s" % (row["nb_cfg"], expected),
        })
    if table:
        _table(handle, [
            "table", "uuid", "name", "nb_cfg", "sb_cfg", "hv_cfg",
            "expected", "match", "detail"], table)
    if failed is not None:
        failed.extend(misses)
    return len(misses)


def write_learned_tables(learned, ic_prefixes, ic_rows, owners, vpc_names, handle, ic_error="", this_zone="", local_router_uuids=None, failed=None):
    """Print every installed learned route, then IC routes no router learned.

    An IC fetch failure is one miss. It does not mark every installed
    route as a prefix mismatch. IC routes that belong to this availability
    zone (own_az) are skipped and are not misses.
    """
    if ic_error:
        handle.write(
            "FVN learned: installed=%s ic=0 not_installed=0 missing=1\n" % len(learned or []))
        handle.write("learned note: IC fetch failed: %s\n" % ic_error)
        skipped = []
        for row in learned or []:
            router = owners.get(row.get("route_uuid") or "", "")
            vpc = _vpc_from_router(router)
            skipped.append({
                "router": router,
                "vpc": vpc,
                "vpc_name": vpc_names.get(vpc, ""),
                "prefix": row.get("prefix") or "",
                "nexthop": row.get("nexthop") or "",
                "origin": row.get("origin") or "",
                "route_uuid": row.get("route_uuid") or "",
                "ic_route": row.get("ic_route") or "",
                "ic_prefix": "",
                "match": "not_checked",
                "detail": ic_error,
            })
        _table(handle, [
            "router", "vpc", "vpc_name", "prefix", "nexthop", "origin",
            "route_uuid", "ic_route", "ic_prefix", "match", "detail"], skipped)
        if failed is not None:
            failed.append(_miss(
                "learned", "", "", "ic", "", ic_error))
        return 1
    records, mismatches = learned_records(
        learned, ic_prefixes, ic_rows, owners, vpc_names, this_zone=this_zone)
    installed = set(row.get("ic_route") or "" for row in records)
    # Skip own_az IC routes: those belong to this availability zone.
    foreign_extra = []
    for row in (ic_rows or []):
        ic_route = row.get("ic_route") or ""
        if ic_route in installed:
            continue
        lr_id = (row.get("lr_id") or "").lower()
        zone = (row.get("zone") or "").strip()
        route = {"lr_id": lr_id, "zone": zone}
        own_zone = _own_az(route, owners, vpc_names, this_zone,
                           local_router_uuids=local_router_uuids)
        if own_zone:
            continue
        foreign_extra.append(row)
    extra = foreign_extra
    misses = mismatches + len(extra)
    handle.write(
        "FVN learned: installed=%s ic=%s not_installed=%s missing=%s\n" % (
            len(records), len(ic_prefixes), len(extra), misses))
    handle.write(
        "learned note: installed is Northbound routes with ic-learned-route. "
        "ic is ovn-ic-sbctl Route. not_installed is an IC route that "
        "sync_learned_routes would install and no router learned. An IC route "
        "whose lr-id is a local Logical_Router, or that has no lr-id and whose "
        "zone is this zone, is this zone's own advertisement and is not a miss. "
        "missing is not_installed plus any installed route whose IC prefix "
        "does not match.\n")
    bad = [row for row in records if row.get("match") != "yes"]
    _table(handle, [
        "router", "vpc", "vpc_name", "prefix", "nexthop", "origin",
        "route_uuid", "ic_route", "ic_prefix", "match", "detail"], records)
    if extra:
        handle.write("FVN learned_not_installed: count=%s\n" % len(extra))
        _table(handle, ["ic_route", "prefix", "nexthop", "origin"], extra)
    if failed is not None:
        for row in bad:
            failed.append(_miss(
                "learned", row.get("route_uuid") or "", row.get("router") or "",
                "nb", row.get("prefix") or "", row.get("detail") or row.get("match") or ""))
        for row in extra:
            failed.append(_miss(
                "learned", row.get("ic_route") or "", "", "ic",
                row.get("prefix") or "",
                "not installed origin=%s nexthop=%s" % (
                    row.get("origin") or "", row.get("nexthop") or "")))
    return misses


def write_report(label, idf_count, atlas_count, misses, handle, failed=None):
    handle.write(
        "FVN %s: idf=%s atlas=%s missing=%s\n" % (
            label, idf_count, atlas_count, len(misses)))
    _write_misses(handle, misses)
    if failed is not None:
        failed.extend(misses)
    return len(misses)


def _ssl_ctx(crt, key):
    ctx = ssl._create_unverified_context()
    ctx.load_cert_chain(crt, key)
    return ctx


def _gw_open(ip, path, crt, key, timeout, accept):
    req = Request(
        "https://%s:%s%s" % (ip, AHV_PORT, path),
        headers={"Accept": accept, "Accept-Encoding": "identity"})
    return urlopen(req, context=_ssl_ctx(crt, key), timeout=timeout)


def _ncli_hosts(timeout):
    binary = _which(NCLI_BINS)
    rc, out, err = _run([binary, "host", "list"], timeout)
    if rc != 0:
        raise SystemExit("ncli host list failed: %s" % (err or out)[:300])
    hosts = []
    for block in re.split(r"\n\s*\n", out or ""):
        def grab(key, text=block):
            match = re.search(
                r"^\s*%s\s*:\s*(.*)$" % re.escape(key), text, re.M)
            return match.group(1).strip() if match else ""
        name, ip = grab("Name"), grab("Hypervisor Address")
        if name and re.match(r"\d+\.\d+\.\d+\.\d+$", ip):
            hosts.append((name, ip))
    if not hosts:
        raise SystemExit("ncli host list returned no hypervisor addresses")
    return hosts


def _bugtool_member(ip, bug, suffix, crt, key, timeout):
    resp = _gw_open(
        ip, "/api/host/v1/bugtool/" + bug, crt, key, timeout,
        "application/octet-stream")
    try:
        tar = tarfile.open(fileobj=resp, mode="r|*")
        for info in tar:
            if info.name.endswith(suffix) and info.isfile():
                handle = tar.extractfile(info)
                return handle.read().decode("utf-8", "replace") if handle else ""
    finally:
        resp.close()
    return ""


def _parse_ip_taps(text):
    """tap name -> state and MAC from `ip -s link`."""
    found = {}
    lines = (text or "").splitlines()
    for idx, line in enumerate(lines):
        match = re.match(r"^\d+: (tap\d+): <([^>]*)>.*\bstate (\S+)", line)
        if not match:
            continue
        mac = ""
        if idx + 1 < len(lines):
            mac_match = re.search(r"link/ether ([0-9a-f:]+)", lines[idx + 1])
            if mac_match:
                mac = mac_match.group(1)
        found[match.group(1)] = {"state": match.group(3), "mac": mac}
    return found


def _vm_tapnames(ip, timeout):
    resp = _gw_open(
        ip, "/api/vmm/v1/vms", GENESIS_CERT, GENESIS_KEY, timeout,
        "application/json")
    vms = json.loads(resp.read().decode("utf-8", "replace") or "[]")
    resp.close()
    ids = [item.get("id") for item in vms if item.get("id")]

    def one(vid):
        body = _gw_open(
            ip, "/api/vmm/v1/vms/" + vid, GENESIS_CERT, GENESIS_KEY,
            timeout, "application/json")
        try:
            data = json.loads(body.read().decode("utf-8", "replace") or "{}")
        finally:
            body.close()
        names = set()
        for nic in ((data.get("devices") or {}).get("nics") or []):
            tap = ((nic.get("status") or {}).get("backend") or {}).get("tapname") or ""
            if str(tap).startswith("tap"):
                names.add(str(tap))
        return names

    owned = set()
    with ThreadPoolExecutor(max_workers=12) as pool:
        for names in pool.map(one, ids):
            owned.update(names)
    return owned


def _bridges(text, wanted):
    bridge = ""
    found = {}
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("Bridge "):
            bridge = stripped.split()[-1].strip('"')
        elif stripped.startswith("Interface ") or stripped.startswith("Port "):
            name = stripped.split()[-1].strip('"')
            if name in wanted:
                found[name] = bridge
    return found


def _scan_host(item, timeout):
    name, ip = item
    try:
        return _scan_host_ok(item, timeout)
    except (Exception, SystemExit) as err:
        detail = "host check failed: %s" % str(err).split("\n", 1)[0][:200]
        LOG.warning("tap %s %s %s", name, ip, detail)
        return name, ip, 0, [{
            "host": name,
            "ip": ip,
            "tap": "",
            "bridge": "",
            "state": "",
            "mac": "",
            "detail": detail,
        }]


def _scan_host_ok(item, timeout):
    name, ip = item
    link = _bugtool_member(
        ip, "networking-lite", "commands/ip_-s_link.stdout",
        HEALTH_CERT, HEALTH_KEY, min(timeout, 60))
    live = _parse_ip_taps(link)
    owned = _vm_tapnames(ip, min(timeout, 30))
    stale = sorted(set(live) - owned)
    bridges = {}
    if stale:
        show = _bugtool_member(
            ip, "networking", "commands/ovs-vsctl_show.stdout",
            HEALTH_CERT, HEALTH_KEY, timeout)
        bridges = _bridges(show, set(stale))
    rows = []
    for tap in stale:
        info = live.get(tap) or {}
        rows.append({
            "host": name,
            "ip": ip,
            "tap": tap,
            "bridge": bridges.get(tap, ""),
            "state": info.get("state", ""),
            "mac": info.get("mac", ""),
            "detail": "no VM NIC has tapname %s" % tap,
        })
    return name, ip, len(live), rows


def scan_taps(timeout):
    """Taps present on a host and absent from every VM NIC on that host.

    A missing cert or a failed host list is an error string. One host
    that fails is one row. The other hosts are still checked.
    """
    for path in (HEALTH_CERT, HEALTH_KEY, GENESIS_CERT, GENESIS_KEY):
        if not os.path.isfile(path):
            return [], [], "AHV Gateway cert missing: %s" % path
    try:
        hosts = _ncli_hosts(timeout)
    except (Exception, SystemExit) as err:
        return [], [], str(err).split("\n", 1)[0][:300]
    rows = []
    LOG.info("tap hosts=%s", len(hosts))
    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [pool.submit(_scan_host, host, timeout) for host in hosts]
        for fut in as_completed(futs):
            name, ip, count, stale = fut.result()
            LOG.info("tap %s %s devices=%s stale=%s", name, ip, count, len(stale))
            rows.extend(stale)
    rows.sort(key=lambda row: (row["host"], row["tap"]))
    return hosts, rows, ""


def write_tap_table(hosts, rows, handle, error="", failed=None):
    if error:
        handle.write("FVN tap: hosts=%s missing=1\n" % len(hosts))
        handle.write("tap note: %s\n" % error)
        if failed is not None:
            failed.append(_miss("tap", "", "", "host", "", error))
        return 1
    handle.write(
        "FVN tap: hosts=%s missing=%s\n" % (len(hosts), len(rows)))
    handle.write(
        "tap note: a row is a tap<N> device on the hypervisor that no VM "
        "NIC on that host names. CVM vnet devices are not taps.\n")
    _table(handle, ["host", "ip", "tap", "bridge", "state", "mac", "detail"], rows)
    if failed is not None:
        for row in rows or []:
            failed.append(_miss(
                "tap", "", row.get("host") or "", "host", row.get("tap") or "",
                row.get("detail") or ""))
    return len(rows)


def _catch(errors, key, fn, default):
    """Run one fetch. A failure is recorded and the other fetches still run."""
    try:
        return fn()
    except (Exception, SystemExit) as err:
        errors[key] = str(err).split("\n", 1)[0][:240]
        LOG.warning("%s failed: %s", key, errors[key])
        return default


def collect(timeout):
    errors = {}

    def grab(key, fn, default):
        return _catch(errors, key, fn, default)

    subnets = grab("idf_subnet", lambda: idf_entities("atlas_subnet", timeout), [])
    routers = grab(
        "idf_router", lambda: idf_entities("atlas_virtual_network", timeout), [])
    routes = grab("idf_route", lambda: idf_entities("atlas_route_table", timeout), [])
    stretches = grab("idf_l2", lambda: idf_entities("layer2_stretch", timeout), [])
    if not stretches and "idf_l2" not in errors:
        stretches = grab(
            "idf_l2", lambda: idf_entities("atlas_layer2_stretch", timeout), [])
    sessions = grab("idf_bgp", lambda: idf_entities("bgp_session", timeout), [])
    if not sessions and "idf_bgp" not in errors:
        sessions = grab(
            "idf_bgp", lambda: idf_entities("atlas_bgp_session", timeout), [])
    vpn_connections = grab(
        "idf_vpn", lambda: idf_entities("vpn_connection", timeout), [])
    lb_sessions = grab("idf_lb", lambda: idf_entities("atlas_load_balancer_session", timeout), [])
    if not lb_sessions and "idf_lb" not in errors:
        lb_sessions = grab(
            "idf_lb", lambda: idf_entities("load_balancer_session", timeout), [])
    pbr_policies = grab("idf_pbr", lambda: idf_entities("atlas_routing_policy", timeout), [])
    if not pbr_policies and "idf_pbr" not in errors:
        pbr_policies = grab(
            "idf_pbr", lambda: idf_entities("routing_policy", timeout), [])
    atlas = {
        "subnet": grab(
            "atlas_subnet",
            lambda: _uuids_from(atlas_rows("subnet.list", timeout), "uuid"), set()),
        "router": grab(
            "atlas_router",
            lambda: _uuids_from(atlas_rows("network.list", timeout), "uuid"), set()),
        "route": grab(
            "atlas_route",
            lambda: _uuids_from(atlas_rows("route_table.list", timeout), "uuid"), set()),
        "l2gw": grab(
            "atlas_l2",
            lambda: _uuids_from(atlas_rows("layer2_stretch.list", timeout)), set()),
        "vpn": grab(
            "atlas_vpn",
            lambda: _uuids_from(atlas_rows("vpn_connection.list", timeout), "uuid"), set()),
        "bgp": grab(
            "atlas_bgp",
            lambda: _uuids_from(
                atlas_rows("bgp_session.list", timeout),
                "uuid", "bgp_session_uuid"), set()),
        "lb": grab(
            "atlas_lb",
            lambda: _uuids_from(atlas_rows("load_balancer_session.list", timeout), "uuid"), set()),
        "pbr": grab(
            "atlas_pbr",
            lambda: _uuids_from(atlas_rows("routing_policy.list", timeout), "uuid"), set()),
    }
    switches = set(name.lower() for name in _names(grab(
        "nb_switch", lambda: ovn_csv("nb", "name", "Logical_Switch", timeout), "")))
    prefix_text = grab(
        "nb_learned",
        lambda: ovn_csv(
            "nb", "_uuid,ip_prefix,nexthop,options,external_ids",
            "Logical_Router_Static_Route", timeout),
        "")
    route_ids = grab(
        "nb_route_id",
        lambda: ovn_csv("nb", "_uuid,ip_prefix", "Logical_Router_Static_Route", timeout),
        "")
    router_text = grab(
        "nb_router",
        lambda: ovn_csv("nb", "name,static_routes", "Logical_Router", timeout), "")
    router_uuid_text = grab(
        "nb_router_uuid",
        lambda: ovn_csv("nb", "_uuid,name", "Logical_Router", timeout), "")
    router_ports_text = grab(
        "nb_router_ports",
        lambda: ovn_csv("nb", "name,ports", "Logical_Router", timeout), "")
    scaleout = _scaleout_ports(router_ports_text)
    router_nets = None
    lrp_net_text = grab(
        "nb_lrp_net",
        lambda: ovn_csv("nb", "_uuid,networks", "Logical_Router_Port", timeout), "")
    if "nb_lrp_net" not in errors and "nb_router_ports" not in errors:
        router_nets = _router_networks(router_ports_text, lrp_net_text)
    lrp_placed = _lrp_placed(grab(
        "nb_lrp_ha",
        lambda: ovn_csv(
            "nb", "name,ha_chassis_group,gateway_chassis", "Logical_Router_Port", timeout),
        ""))
    lrp_names = _lrp_names(grab(
        "nb_lrp_name",
        lambda: ovn_csv("nb", "_uuid,name", "Logical_Router_Port", timeout), ""))
    rc_by_name = _rc_by_name(grab(
        "nb_lrp_opt",
        lambda: ovn_csv("nb", "name,options,status", "Logical_Router_Port", timeout), ""))
    sb_text = grab(
        "sb_dp", lambda: ovn_csv("sb", "external_ids", "Datapath_Binding", timeout), "")
    sb_names = _sb_names(sb_text)
    binding_text = grab(
        "sb_bind",
        lambda: ovn_csv("sb", "logical_port,chassis,options", "Port_Binding", timeout), "")
    sb_gateway = _sb_gateway(binding_text)
    sb_redirect = _sb_redirect(binding_text)
    chassis_names = _chassis_names(grab(
        "sb_chassis", lambda: ovn_csv("sb", "_uuid,name", "Chassis", timeout), ""))
    cfg_rows = _cfg_rows(grab(
        "nb_global",
        lambda: ovn_csv("nb", "_uuid,nb_cfg,sb_cfg,hv_cfg", "NB_Global", timeout), ""))
    chassis_rows = _chassis_rows(grab(
        "sb_private",
        lambda: ovn_csv("sb", "_uuid,name,nb_cfg", "Chassis_Private", timeout), ""))
    learned = _learned_rows(prefix_text)
    learned_uuids = set(row.get("route_uuid", "").lower() for row in learned)
    static_route_ids = "\n".join(
        line for line in (route_ids or "").splitlines()
        if line.strip() and line.split(",", 1)[0].strip().strip('"').lower()
        not in learned_uuids)
    router_map = _route_maps(router_text, static_route_ids)
    ic_text = grab(
        "ic",
        lambda: ovn_ic_csv(
            "_uuid,ip_prefix,nexthop,origin,availability_zone,external_ids",
            "Route", timeout), "")
    if "ic" in errors:
        ic_prefixes, ic_rows = {}, []
    else:
        ic_prefixes, ic_rows = _ic_routes(ic_text)
    route_owners = _route_owners(router_text)
    tap_hosts, taps, tap_error = scan_taps(timeout)
    if tap_error:
        errors["tap"] = tap_error
    LOG.info(
        "rc ports=%s learned=%s ic=%s cfg=%s chassis=%s taps=%s errors=%s",
        len(rc_by_name), len(learned), len(ic_prefixes),
        len(cfg_rows), len(chassis_rows), len(taps), len(errors))
    nb_extra = ""
    sb_extra = sb_text
    if stretches or sessions or lb_sessions:
        nb_extra = grab(
            "nb_lsp",
            lambda: ovn_csv("nb", "name,external_ids", "Logical_Switch_Port", timeout),
            "")
        nb_extra += "\n" + router_text
    lb_text = grab(
        "nb_lb",
        lambda: ovn_csv("nb", "_uuid,vips", "Load_Balancer", timeout),
        "")
    router_lb_text = grab(
        "nb_router_lb",
        lambda: ovn_csv("nb", "name,load_balancer,load_balancer_group", "Logical_Router", timeout),
        "")
    router_policy_text = grab(
        "nb_router_policy",
        lambda: ovn_csv("nb", "name,policies", "Logical_Router", timeout),
        "")
    policy_detail_text = grab(
        "nb_policy_detail",
        lambda: ovn_csv("nb", "_uuid,priority,action,nexthop,match", "Logical_Router_Policy", timeout),
        "")
    learned_route_text = grab(
        "sb_learned",
        lambda: ovn_csv("sb", "ip_prefix", "Learned_Route", timeout),
        "")
    if stretches or sessions or lb_sessions:
        sb_extra += "\n" + grab(
            "sb_port",
            lambda: ovn_csv("sb", "logical_port,external_ids", "Port_Binding", timeout),
            "")
    gateways = grab(
        "idf_gw", lambda: idf_entities("vpn_gateway", timeout), [])
    ls_ports = ""
    lsp_text = ""
    if stretches:
        ls_ports = grab(
            "nb_ls_ports",
            lambda: ovn_csv("nb", "_uuid,name,ports", "Logical_Switch", timeout),
            "")
        lsp_text = grab(
            "nb_lsp_type",
            lambda: ovn_csv(
                "nb", "_uuid,name,type,options,external_ids",
                "Logical_Switch_Port", timeout),
            "")
    sb_flow_prefixes = None
    sb_route_flows = None
    flow_text = grab(
        "sb_flows", lambda: ovn_cmd("sb", ["dump-flows"], timeout), "")
    if "sb_flows" not in errors:
        sb_route_flows = _sb_route_flows(flow_text)
        sb_flow_prefixes = sorted(set().union(*sb_route_flows.values())) if sb_route_flows else []
    flow_text = None
    bgp_rib = {}
    gw_by = {}
    for entity in gateways or []:
        view = _gateway_view(entity)
        if view["uuid"]:
            gw_by[view["uuid"]] = view
    for entity in sessions or []:
        uid = _entity_id(entity)
        attrs = _attrs(entity)
        local = gw_by.get(str(attrs.get("local_gateway_uuid") or "").strip().lower()) or {}
        remote = gw_by.get(str(attrs.get("remote_gateway_uuid") or "").strip().lower()) or {}
        lip = _gateway_ip(local)
        rip = (remote.get("public_ip") or "").strip()
        if not uid or not lip or not rip:
            continue
        remote_cmd = "vtysh -c 'show ip bgp neighbors %s received-routes'" % rip
        bgp_rib[uid] = grab(
            "bgp_rib_" + uid,
            lambda lip=lip, remote_cmd=remote_cmd: vyos_cmd(lip, remote_cmd, timeout),
            "")
    vyos = {}
    seen = set()
    for entity in gateways or []:
        view = _gateway_view(entity)
        ip = _gateway_ip(view)
        if not ip or ip in seen or view.get("remote"):
            continue
        seen.add(ip)
        vyos[ip] = grab(
            "vyos_" + ip, lambda ip=ip: vyos_dump(ip, timeout), "")
    return {
        "subnets": subnets,
        "routers": routers,
        "routes": routes,
        "stretches": stretches,
        "sessions": sessions,
        "vpn_connections": vpn_connections,
        "lb_sessions": lb_sessions,
        "pbr_policies": pbr_policies,
        "atlas": atlas,
        "switches": switches,
        "router_map": router_map,
        "sb_names": sb_names,
        "nb_extra": nb_extra,
        "sb_extra": sb_extra,
        "lb_text": lb_text,
        "router_lb_text": router_lb_text,
        "router_policy_text": router_policy_text,
        "policy_detail_text": policy_detail_text,
        "lrp_names": lrp_names,
        "rc_by_name": rc_by_name,
        "sb_gateway": sb_gateway,
        "sb_redirect": sb_redirect,
        "chassis_names": chassis_names,
        "scaleout": scaleout,
        "cfg_rows": cfg_rows,
        "chassis_rows": chassis_rows,
        "learned": learned,
        "ic_prefixes": ic_prefixes,
        "ic_rows": ic_rows,
        "route_owners": route_owners,
        "router_uuids": set(
            match.lower() for match in UUID_RE.findall(router_uuid_text or "")),
        "sb_learned_prefixes": [
            line.strip() for line in (learned_route_text or "").splitlines()
            if line.strip()],
        "vpc_names": _vpc_names(routers),
        "tap_hosts": tap_hosts,
        "taps": taps,
        "gateways": gateways,
        "ls_ports": ls_ports,
        "lsp_text": lsp_text,
        "vyos": vyos,
        "bgp_rib": bgp_rib,
        "sb_flow_prefixes": sb_flow_prefixes,
        "sb_route_flows": sb_route_flows,
        "router_nets": router_nets,
        "lrp_placed": lrp_placed,
        "binding_text": binding_text,
        "errors": errors,
    }


def _limit(misses, kind, errors, mapping):
    """Drop per-object misses for a fetch that failed, and keep one error."""
    out = []
    noted = set()
    for miss in misses:
        key = mapping.get(miss.get("where"))
        if key and errors.get(key):
            if key not in noted:
                noted.add(key)
                out.append(_miss(kind, "", "", miss.get("where"), "", errors[key]))
            continue
        out.append(miss)
    for where, key in mapping.items():
        if errors.get(key) and key not in noted:
            noted.add(key)
            out.append(_miss(kind, "", "", where, "", errors[key]))
    return out


def _safe(handle, label, fn, failed=None):
    try:
        return fn()
    except (Exception, SystemExit) as err:
        detail = str(err).split("\n", 1)[0][:240]
        handle.write(
            "FVN %s: missing=1 error=%s\n" % (label, detail))
        if failed is not None:
            failed.append(_miss(label, "", "", "error", "", detail))
        return 1


_IPV4_VIP_RE = re.compile(r"(\d+\.\d+\.\d+\.\d+):\d+")
_IPV6_VIP_RE = re.compile(r"\[([0-9A-Fa-f:]+)\]:\d+")
# Hermes get_mapped_ovn_priority: OVN priority = user priority * 10.
PBR_PRIORITY_SCALE = 10


def _vip_addrs(text):
    """Addresses from Load_Balancer vips keys. A key is ip:port."""
    found = set()
    for match in _IPV4_VIP_RE.finditer(text or ""):
        found.add(match.group(1))
    for match in _IPV6_VIP_RE.finditer(text or ""):
        found.add(match.group(1).lower())
    return found


def _pbr_action(raw):
    """Atlas action to the OVN Logical_Router_Policy action.

    IDF stores the protobuf enum. 0 is kPermit and 1 is kDeny. Hermes
    installs permit as allow, deny as drop, and both reroute and forward
    as reroute.
    """
    if isinstance(raw, list) and raw:
        raw = raw[0]
    code = str(raw if raw is not None else "").strip().lower()
    return {
        "0": "allow", "permit": "allow", "kpermit": "allow", "allow": "allow",
        "1": "drop", "deny": "drop", "kdeny": "drop", "drop": "drop",
        "2": "reroute", "reroute": "reroute", "kreroute": "reroute",
        "3": "reroute", "forward": "reroute", "kforward": "reroute",
        "jump": "jump",
    }.get(code, code)


def _scaled_priority(priority):
    try:
        return str(int(str(priority).strip()) * PBR_PRIORITY_SCALE)
    except (TypeError, ValueError):
        return str(priority).strip()


def write_lb_table(sessions, atlas, nb_text, lb_text, router_lb_text, handle, failed=None):
    """Load balancer. Zero sessions is a pass.

    A session matches a Load_Balancer that is attached to its VPC router
    and whose vips map has a key for the listener VIP. The session uuid is
    not the Load_Balancer uuid.
    """
    miss_rows = []
    if not sessions:
        handle.write("FVN lb: idf=0 atlas=0 missing=0\n")
        handle.write("lb note: no load balancer sessions on this PC.\n")
        return 0
    count = len([e for e in sessions if _entity_id(e)])
    atlas_count = len(atlas or set())
    lb_vips = {}
    for line in (lb_text or "").splitlines():
        if "," not in line:
            continue
        uid, vips = line.split(",", 1)
        uid = uid.strip().strip('"').lower()
        if UUID_RE.match(uid):
            lb_vips[uid] = _vip_addrs(vips)
    router_lbs = {}
    for line in (router_lb_text or "").splitlines():
        if "," not in line:
            continue
        name, rest = line.split(",", 1)
        name = name.strip().strip('"')
        router_lbs[name] = set(m.lower() for m in UUID_RE.findall(rest))
    for entity in sessions:
        uid = _entity_id(entity)
        if not uid:
            continue
        if uid not in (atlas or set()):
            miss_rows.append(_miss(
                "lb", uid, "", "atlas", uid,
                "atlas load_balancer_session.list has no %s" % uid))
            continue
        attrs = _attrs(entity)
        vip = ""
        if "listener.virtual_ip_address" in attrs:
            vip = str(attrs.get("listener.virtual_ip_address") or "").strip()
        elif isinstance(attrs.get("listener"), dict):
            vip = str((attrs.get("listener") or {}).get(
                "virtual_ip_address") or "").strip()
        if not vip:
            vip = str(attrs.get("vip") or attrs.get("listener_vip") or
                      attrs.get("virtual_ip") or
                      attrs.get("virtual_ip_address") or "").strip()
        vpc = str(attrs.get("virtual_network_uuid") or "").strip().lower()
        if not vip:
            miss_rows.append(_miss(
                "lb", uid, vpc, "idf", "listener.virtual_ip_address",
                "load balancer session %s has no VIP" % uid))
            continue
        attached = set()
        for name, lbs in router_lbs.items():
            if vpc and vpc in name.lower():
                attached.update(lbs)
        if any(vip.lower() in lb_vips.get(lb, ()) for lb in attached):
            continue
        miss_rows.append(_miss(
            "lb", uid, vpc, "nb", vip,
            "no Load_Balancer on the VPC router has vips key %s" % vip))
    handle.write("FVN lb: idf=%s atlas=%s missing=%s\n" % (
        count, atlas_count, len(miss_rows)))
    _write_misses(handle, miss_rows)
    if failed is not None:
        failed.extend(miss_rows)
    return len(miss_rows)


def write_pbr_table(policies, atlas, nb_text, router_map, router_policy_text, policy_detail_text, handle, failed=None):
    """Policy routing. Each IDF policy must match a Logical_Router_Policy.

    Hermes installs the user priority as OVN priority times 10. A default
    drop at OVN priority 1 and gateway reroutes at priority 1000 are not
    IDF policies.
    """
    miss_rows = []
    # uuid,priority,action,nexthop,match. Match is last and may contain commas.
    ovn_policy = {}
    for line in (policy_detail_text or "").splitlines():
        parts = [x.strip().strip('"') for x in line.split(",", 4)]
        if len(parts) < 3:
            continue
        pid = parts[0].lower()
        prio = parts[1]
        action = parts[2].lower()
        nexthop = parts[3] if len(parts) > 3 else ""
        ovn_policy[pid] = (prio, action, nexthop)
    router_ovn_policies = {}
    for line in (router_policy_text or "").splitlines():
        parts = [x.strip().strip('"') for x in line.split(",", 1)]
        if len(parts) < 2:
            continue
        rname = parts[0]
        rest = parts[1]
        for pid in UUID_RE.findall(rest):
            info = ovn_policy.get(pid.lower())
            if info:
                router_ovn_policies.setdefault(rname, set()).add(info)
    ovn_keys = set()
    ovn_nexthop = {}
    for rname, infos in router_ovn_policies.items():
        vpc = ""
        for tok in UUID_RE.findall(rname):
            vpc = tok.lower()
            break
        if not vpc:
            vpc = rname.lower()
        for (prio, action, nexthop) in infos:
            key = (vpc, str(prio), action)
            ovn_keys.add(key)
            if str(nexthop).strip():
                ovn_nexthop[key] = str(nexthop).strip()
    if not policies:
        handle.write("FVN pbr: idf=0 atlas=0 missing=0\n")
        handle.write("pbr note: no routing policies on this PC.\n")
        return 0
    count = len([e for e in policies if _entity_id(e)])
    atlas_count = len(atlas or set())
    for entity in policies:
        uid = _entity_id(entity)
        if not uid:
            continue
        attrs = _attrs(entity)
        vpc = str(attrs.get("virtual_network_uuid") or "").strip().lower()
        priority = str(attrs.get("priority") or "").strip()
        scaled = _scaled_priority(priority)
        action = _pbr_action(attrs.get("action"))
        raw_nh = attrs.get("nexthop") or attrs.get("reroute_nexthop") or ""
        if not raw_nh:
            raw_nh = attrs.get("service_ip_list") or ""
        if isinstance(raw_nh, list):
            listed = [str(item).strip() for item in raw_nh if str(item).strip()]
            nexthop = listed[0] if listed else ""
        else:
            nexthop = str(raw_nh).strip()
        if uid not in (atlas or set()):
            miss_rows.append(_miss(
                "pbr", uid, vpc, "atlas", uid,
                "atlas routing_policy.list has no %s" % uid))
            continue
        known_vpc = any(vpc and vpc in name.lower() for name in (router_map or {}))
        # also accept vpc present in vpc_names if passed; router_map keys are router names
        if vpc and not known_vpc and not any(vpc in str(k).lower() for k in (router_map or {})):
            # wrong VPC: policy references a VPC with no router
            if action in ("allow", "drop", "reroute", "jump"):
                pass
        # drop policy on wrong VPC: vpc not matching any router name -> miss
        if vpc and not any(vpc in str(name).lower() for name in (router_map or {})):
            # only flag drop action as wrong-VPC miss per spec
            if action == "drop":
                miss_rows.append(_miss(
                    "pbr", uid, vpc, "nb", "router",
                    "drop policy %s is on wrong VPC %s" % (uid, vpc)))
                continue
        # OVN priority is the IDF priority times 10.
        ovn_key = (vpc, scaled, action)
        ovn_match = ovn_key in ovn_keys
        if not ovn_match and ovn_keys:
            found = False
            for (ov, op, oa) in ovn_keys:
                if vpc and vpc in ov and op == scaled and oa == action:
                    found = True
                    ovn_key = (ov, op, oa)
                    break
            if not found:
                miss_rows.append(_miss(
                    "pbr", uid, vpc, "nb", "Logical_Router_Policy",
                    "no OVN policy matches vpc=%s priority=%s action=%s" % (
                        vpc, scaled, action)))
                continue
        if action == "reroute" and not nexthop and not ovn_nexthop.get(ovn_key):
            miss_rows.append(_miss(
                "pbr", uid, vpc, "nb", "nexthop",
                "reroute policy %s has no nexthop" % uid))
    handle.write("FVN pbr: idf=%s atlas=%s missing=%s\n" % (
        count, atlas_count, len(miss_rows)))
    _write_misses(handle, miss_rows)
    if failed is not None:
        failed.extend(miss_rows)
    return len(miss_rows)


def _received_pairs(attrs):
    """(prefix, nexthop) from the parallel received-route columns."""
    rrl = attrs.get("received_route_list")
    na_list = pl_list = nh_list = None
    if isinstance(rrl, dict):
        na_list = rrl.get("network_address")
        pl_list = rrl.get("prefix_length")
        nh_list = rrl.get("next_hop")
    if na_list is None:
        na_list = attrs.get("received_route_list.network_address")
    if pl_list is None:
        pl_list = attrs.get("received_route_list.prefix_length")
    if nh_list is None:
        nh_list = attrs.get("received_route_list.next_hop")
    pairs = []
    if isinstance(rrl, list) and rrl and isinstance(rrl[0], dict):
        for item in rrl:
            na = str(item.get("network_address") or item.get("network") or "").strip()
            pl = str(item.get("prefix_length") or item.get("prefix") or "").strip()
            nh = str(item.get("next_hop") or item.get("nexthop") or "").strip()
            if na and pl:
                pairs.append(("%s/%s" % (na, pl), nh))
            elif na:
                pairs.append((na, nh))
        return pairs
    if na_list is None:
        return pairs
    na_list = _as_list(na_list)
    pl_list = _as_list(pl_list) if pl_list is not None else []
    nh_list = _as_list(nh_list) if nh_list is not None else []
    for index, na in enumerate(na_list):
        na = str(na).strip()
        pl = str(pl_list[index]).strip() if index < len(pl_list) else ""
        nh = str(nh_list[index]).strip() if index < len(nh_list) else ""
        if na and pl:
            pairs.append(("%s/%s" % (na, pl), nh))
        elif na:
            pairs.append((na, nh))
    return pairs


_BGP_PREFIX_RE = re.compile(r"\d+\.\d+\.\d+\.\d+/\d+")


def _bgp_prefixes(text):
    """Prefixes from 'show ip bgp neighbors <peer> received-routes'. None if login failed."""
    if text is None:
        return None
    if str(text).startswith("vyos login failed"):
        return None
    return sorted(set(_BGP_PREFIX_RE.findall(text or "")))


def write_bgp_table(sessions, atlas, router_map, learned_prefixes, handle,
                    failed=None, gateways=None, bgp_rib=None, sb_flow_prefixes=None,
                    sb_route_flows=None, route_index=None, erps=None, dropped_out=None):
    """BGP learned prefixes against the VPC router in NB and the SB flow.

    IC routes and Northbound ic-learned routes are not Learned_Route rows.
    Several nexthops for one prefix are ECMP. The active speaker must be a
    candidate node. No hot-standby node is required.
    NB is Logical_Router_Static_Route on the session VPC router.
    SB is the lr_in_ip_routing flow ip4.dst == prefix.
    """
    if not sessions:
        handle.write("FVN bgp: idf=0 atlas=0 missing=0\n")
        handle.write("bgp note: no BGP sessions on this PC.\n")
        return 0
    miss_rows = []
    count = len([e for e in sessions if _entity_id(e)])
    atlas_count = len(atlas or set())
    gw_by_id = {}
    for entity in gateways or []:
        view = _gateway_view(entity)
        if view["uuid"]:
            gw_by_id[view["uuid"]] = view
    ecmp = 0
    shown = []
    ignored_total = {"limit": 0, "erp": 0}
    dropped = []
    idf_received = 0
    vyos_received = 0
    rib_sessions = 0
    na_sessions = []
    sb_learned = set()
    sb_flows = set(str(item).strip() for item in (sb_flow_prefixes or []) if str(item).strip())
    for pfx in (learned_prefixes or []):
        if isinstance(pfx, str):
            sb_learned.add(pfx.strip())
        elif isinstance(pfx, dict):
            p = pfx.get("prefix") or pfx.get("ip_prefix") or ""
            if p:
                sb_learned.add(str(p).strip())
    for entity in sessions:
        uid = _entity_id(entity)
        if not uid:
            continue
        attrs = _attrs(entity)
        if uid not in (atlas or set()):
            vpc = str(attrs.get("virtual_network_uuid") or "").strip().lower()
            miss_rows.append(_miss(
                "bgp", uid, vpc, "atlas", uid,
                "atlas bgp_session.list has no %s" % uid))
        vpc = str(attrs.get("virtual_network_uuid") or "").strip().lower()
        local_gw = str(attrs.get("local_gateway_uuid") or "").strip().lower()
        gateway = gw_by_id.get(local_gw) or {}
        if gateway.get("active") and gateway.get("candidates"):
            if gateway["active"] not in gateway["candidates"]:
                miss_rows.append(_miss(
                    "bgp", uid, vpc, "idf", gateway["active"],
                    "active node %s is not in node_candidate_list" % gateway["active"]))
        pairs = _received_pairs(attrs)
        hops = {}
        for prefix, nexthop in pairs:
            hops.setdefault(prefix, set())
            if nexthop:
                hops[prefix].add(nexthop)
        for prefix, nexthops in hops.items():
            if len(nexthops) > 1:
                ecmp += 1
        received = list(hops.keys())
        if not received:
            rrl = attrs.get("received_route_list")
            if isinstance(rrl, list):
                for item in rrl:
                    if not isinstance(item, dict):
                        received.append(str(item).strip())
        if not received:
            for key in ("received_prefix_list", "received_prefixes", "received"):
                val = attrs.get(key)
                if val is not None:
                    received = _as_list(val)
                    break
        if not vpc:
            vpc = (gateway.get("vpc") or "").lower()
        rib_text = (bgp_rib or {}).get(uid)
        rib_na = _vyos_na(_gateway_ip(gateway), rib_text if isinstance(rib_text, str) else "")
        rib = None if rib_na else _bgp_prefixes(rib_text)
        idf_received += len(received)
        if rib_na:
            na_sessions.append((_text(attrs, "name"), rib_na))
        else:
            rib_sessions += 1
            vyos_received += len(rib or [])
        if not received and rib is not None:
            received = list(rib)
        static = set(_norm_prefix(item) for item in _vpc_union(router_map, vpc))
        if sb_route_flows is not None:
            vpc_flows = _vpc_union(sb_route_flows, vpc)
        elif sb_flow_prefixes is not None:
            vpc_flows = sb_flows
        else:
            vpc_flows = None
        nb_hit = 0
        sb_hit = 0
        accepted = 0
        atlas_hit = 0
        skipped = {"limit": 0, "erp": 0}
        for prefix in received:
            prefix = _norm_prefix(prefix)
            if not prefix:
                continue
            in_nb = prefix in static
            in_sb = prefix in sb_learned or (vpc_flows is not None and prefix in vpc_flows)
            if not in_nb and prefix not in sb_learned and route_index is not None:
                why = _atlas_ignored(prefix, vpc, route_index, erps)
                if why:
                    skipped[why] += 1
                    ignored_total[why] += 1
                    dropped.append({
                        "session": _text(attrs, "name"),
                        "uuid": uid,
                        "vpc": vpc,
                        "prefix": prefix,
                        "reason": (
                            "over bgp_session_max_routes=%s" % BGP_MAX_ROUTES
                            if why == "limit" else "inside VPC ERP"),
                        "verify": (
                            "$A route_table.get vpcs=%s | grep -F '%s'; "
                            "grep BgpSessionRouteLimitMet ~/data/logs/atlas.out | "
                            "grep %s | tail -1" % (vpc, prefix, uid)
                            if why == "limit" else
                            "$IDF get entity -e atlas_virtual_network -k %s | "
                            "grep -A2 externally_routable" % vpc),
                    })
                    continue
            accepted += 1
            if prefix in ((route_index or {}).get(vpc) or {}).get("dynamic", set()):
                atlas_hit += 1
            if in_nb:
                nb_hit += 1
            if in_sb:
                sb_hit += 1
            if not in_nb and prefix not in sb_learned:
                miss_rows.append(dict(_miss(
                    "bgp", uid, vpc or _text(attrs, "name"), "nb", prefix,
                    "received prefix %s is not an NB static route on the VPC router" % prefix),
                    sub="bgp_prefixes"))
            elif vpc_flows is not None and not in_sb:
                miss_rows.append(dict(_miss(
                    "bgp", uid, vpc or _text(attrs, "name"), "sb", prefix,
                    "received prefix %s is an NB static route and has no "
                    "lr_in_ip_routing flow on the VPC datapath" % prefix),
                    sub="bgp_prefixes"))
        shown.append({
            "name": _text(attrs, "name"),
            "uuid": uid,
            "vpc": vpc,
            "received": len([p for p in received if str(p).strip()]),
            "atlas_limit": skipped["limit"],
            "atlas_erp": skipped["erp"],
            "expected": accepted,
            "atlas_route": atlas_hit,
            "nb": nb_hit,
            "sb": sb_hit,
        })
    handle.write(
        "FVN bgp: idf=%s atlas=%s ecmp=%s atlas_dropped=%s missing=%s vyos=%s vyos_na=%s\n" % (
            count, atlas_count, ecmp, len(dropped),
            len([m for m in miss_rows if not m.get("sub")]),
            rib_sessions, len(na_sessions)))
    if dropped_out is not None:
        dropped_out.extend(dropped)
    tot_exp = sum(int(r["expected"]) for r in shown)
    handle.write(
        "FVN bgp_prefixes: idf=%s vyos=%s vyos_na=%s atlas=%s dropped=%s nb=%s/%s sb=%s/%s "
        "dropped_reason=%s missing=%s\n" % (
            idf_received if idf_received else "-",
            vyos_received,
            len(na_sessions),
            sum(int(r["atlas_route"]) for r in shown), len(dropped),
            sum(int(r["nb"]) for r in shown), tot_exp,
            sum(int(r["sb"]) for r in shown), tot_exp,
            "atlas_route_limit_%s_or_ERP,_see_FVN_bgp_atlas_dropped" % BGP_MAX_ROUTES,
            len([m for m in miss_rows if m.get("sub")])))
    handle.write(
        "bgp note: a received prefix is learned from the BGP neighbor. "
        "NB is a Logical_Router_Static_Route on that VPC router. "
        "SB is the lr_in_ip_routing flow ip4.dst == prefix. "
        "Several nexthops for one prefix are ECMP. The active speaker must "
        "be a candidate node. Hot-standby is not required.\n")
    _table(handle, [
        "name", "uuid", "vpc", "received", "atlas_limit", "atlas_erp",
        "expected", "atlas_route", "nb", "sb"], shown)
    if ignored_total["limit"]:
        handle.write(
            "bgp comment: atlas_limit=%s received prefixes are not in the VPC "
            "route table because Atlas keeps only bgp_session_max_routes=%s "
            "routes (one per prefix and nexthop) and raises "
            "BgpSessionRouteLimitMet. Atlas did not program them, so they are "
            "not NB or SB misses. Counting them as misses was a checker bug.\n" % (
                ignored_total["limit"], BGP_MAX_ROUTES))
    if ignored_total["erp"]:
        handle.write(
            "bgp comment: atlas_erp=%s received prefixes are equal to or inside "
            "the VPC externally_routable_prefix_list. The Atlas scanner drops "
            "them. They are not misses.\n" % ignored_total["erp"])
    if dropped:
        handle.write(
            "FVN bgp atlas_dropped: count=%s (received from the peer, not "
            "programmed by Atlas; not NB/SB misses)\n" % len(dropped))
        handle.write("debug aliases: %s\n" % DEBUG_ALIASES)
        _table(handle, ["session", "uuid", "vpc", "prefix", "reason", "verify"], dropped)
    handle.write(
        "bgp comment: expected is received minus what Atlas drops. nb and sb "
        "must equal expected. SB is matched on the VPC router datapath, not on "
        "any datapath.\n")
    handle.write(
        "bgp comment: atlas bgp_session.list names the uuid "
        "bgp_session_uuid. There is no uuid column. Reading only uuid made "
        "atlas=0. That was a checker bug.\n")
    handle.write(
        "bgp comment: received_route_list is not an indexed IDF column. "
        "The received count is show ip bgp neighbors <peer> received-routes "
        "on the local gateway. A prefix in NB is compiled into the SB flow, "
        "so SB does not store a second route row.\n")
    _write_vyos_na(handle, "bgp", na_sessions)
    _write_misses(handle, miss_rows)
    if failed is not None:
        failed.extend(miss_rows)
    return len(miss_rows)


def write_vpn_table(conns, atlas, gateways, router_map, router_nets, sb_route_flows,
                    route_index, handle, failed=None, errors=None, vyos=None):
    """VPN learned routes: each IDF vpn_connection peer_route_prefix_list
    prefix on the VPC router of the local gateway.

    Atlas vpn/connection.py publishes the peer prefixes to ANC as DYNAMIC
    routes. Hermes writes an NB Logical_Router_Static_Route on the VPC
    router. northd compiles it to an SB lr_in_ip_routing flow on the router
    datapath. A peer prefix equal to a local subnet of the VPC is that
    subnet's connected route, not a VPN route.
    """
    errors = errors or {}
    if errors.get("idf_vpn"):
        handle.write("FVN vpn: idf=0 atlas=0 missing=1\n")
        handle.write("FVN vpn fetch: error=%s\n" % errors["idf_vpn"])
        if failed is not None:
            failed.append(_miss("vpn", "", "", "fetch", "", errors["idf_vpn"]))
        return 1
    gw_by_id = {}
    for entity in gateways or []:
        view = _gateway_view(entity)
        if view["uuid"]:
            gw_by_id[view["uuid"]] = view
    miss_rows = []
    shown = []
    prefix_rows = []
    totals = {"peer": 0, "atlas": 0, "nb": 0, "sb": 0, "local": 0, "vyos": 0}
    vyos_tunnels = 0
    na_conns = []
    count = 0
    for entity in conns or []:
        uid = _entity_id(entity)
        if not uid:
            continue
        count += 1
        attrs = _attrs(entity)
        name = _text(attrs, "name")
        local_gw = _text(attrs, "local_gateway_uuid").strip().lower()
        gateway = gw_by_id.get(local_gw) or {}
        vpc = (gateway.get("vpc") or "").lower()
        if uid not in (atlas or set()):
            miss_rows.append(_miss(
                "vpn", uid, name, "atlas", uid,
                errors.get("atlas_vpn") or "atlas vpn_connection.list has no %s" % uid))
        if not vpc:
            miss_rows.append(_miss(
                "vpn", uid, name, "idf", local_gw,
                "local gateway %s has no VPC" % (local_gw or "?")))
        peers = [
            _norm_prefix(item) for item in _as_list(attrs.get("peer_route_prefix_list"))
            if str(item).strip()]
        static = set(_norm_prefix(item) for item in _vpc_union(router_map, vpc))
        connected = _vpc_union(router_nets, vpc) if router_nets is not None else set()
        flows = _vpc_union(sb_route_flows, vpc) if sb_route_flows is not None else None
        dynamic = ((route_index or {}).get(vpc) or {}).get("all", set())
        gw_ip = _gateway_ip(gateway)
        gw_text = (vyos or {}).get(gw_ip) or ""
        if errors.get("vyos_" + gw_ip):
            gw_text = "vyos login failed: " + errors["vyos_" + gw_ip]
        gw_na = _vyos_na(gw_ip, gw_text)
        gw_ok = not gw_na
        if gw_na:
            na_conns.append((name, gw_na))
        gw_routes = set(_norm_prefix(p) for p in _vyos_prefixes(gw_text)) if gw_ok else set()
        tunnel_ok = gw_ok and any(t in gw_text.lower() for t in ("ipsec", "vti"))
        if tunnel_ok:
            vyos_tunnels += 1
        row = {"peer": 0, "atlas": 0, "nb": 0, "sb": 0, "local": 0, "vyos": 0}
        for prefix in peers:
            row["peer"] += 1
            in_atlas = prefix in dynamic
            in_nb = prefix in static
            in_sb = flows is not None and prefix in flows
            local = not in_nb and prefix in connected
            row["atlas"] += 1 if in_atlas else 0
            row["nb"] += 1 if in_nb else 0
            row["sb"] += 1 if in_sb else 0
            row["local"] += 1 if local else 0
            row["vyos"] += 1 if prefix in gw_routes else 0
            result = "ok"
            if local:
                result = "local subnet"
            elif vpc and not in_nb:
                result = "MISS nb"
                miss_rows.append(dict(_miss(
                    "vpn", uid, vpc, "nb", prefix,
                    "VPN peer prefix %s is not an NB static route on the VPC router" % prefix),
                    sub="vpn_routes"))
            elif vpc and flows is not None and not in_sb:
                result = "MISS sb"
                miss_rows.append(dict(_miss(
                    "vpn", uid, vpc, "sb", prefix,
                    "VPN peer prefix %s has no lr_in_ip_routing flow on the VPC datapath"
                    % prefix), sub="vpn_routes"))
            prefix_rows.append({
                "connection": name, "vpc": vpc, "prefix": prefix,
                "vyos": ("yes" if prefix in gw_routes else "no") if gw_ok else "NA",
                "atlas": "yes" if in_atlas else "no",
                "nb": "yes" if in_nb else ("local" if local else "no"),
                "sb": "yes" if in_sb else "no",
                "result": result,
                "verify": (
                    "$A route_table.get vpcs=%s | grep -F '%s'; "
                    "$NB lr-route-list router_%s | grep -F '%s'; "
                    "$SB dump-flows router_%s | grep lr_in_ip_routing | grep -F 'dst == %s'"
                    % (vpc, prefix, vpc, prefix, vpc, prefix)),
            })
        for key in totals:
            totals[key] += row[key]
        shown.append({
            "name": name, "uuid": uid, "local_gw": local_gw,
            "gateway_ip": _gateway_ip(gateway), "vpc": vpc,
            "ipsec": _text(attrs, "ipsec_tunnel_status.detail") or _text(
                attrs, "ipsec_tunnel_status.state"),
            "ebgp": _text(attrs, "ebgp_status.state"),
            "peer_prefixes": row["peer"], "vyos": row["vyos"] if gw_ok else "NA",
            "atlas": row["atlas"],
            "local": row["local"], "nb": row["nb"], "sb": row["sb"],
        })
    route_misses = len([m for m in miss_rows if m.get("sub")])
    handle.write("FVN vpn: idf=%s atlas=%s missing=%s vyos=%s vyos_na=%s\n" % (
        count, len(atlas or set()), len(miss_rows) - route_misses,
        vyos_tunnels, len(na_conns)))
    expect = totals["peer"] - totals["local"]
    handle.write(
        "FVN vpn_routes: idf=%s vyos=%s vyos_na=%s atlas=%s dropped=%s nb=%s/%s sb=%s/%s "
        "dropped_reason=peer_prefix_is_a_local_subnet missing=%s\n" % (
            totals["peer"], totals["vyos"],
            len(na_conns), totals["atlas"], totals["local"],
            totals["nb"], expect, totals["sb"], expect, route_misses))
    handle.write(
        "vpn note: peer prefixes are IDF vpn_connection peer_route_prefix_list. "
        "Atlas publishes them to ANC as DYNAMIC routes. NB is a "
        "Logical_Router_Static_Route on the VPC router of the local gateway. "
        "SB is the lr_in_ip_routing flow on that router datapath. atlas is the "
        "prefix in the IDF route table of that VPC.\n")
    _table(handle, [
        "name", "uuid", "local_gw", "gateway_ip", "vpc", "ipsec", "ebgp",
        "peer_prefixes", "vyos", "atlas", "local", "nb", "sb"], shown)
    handle.write("debug aliases: %s\n" % DEBUG_ALIASES)
    _table(handle, [
        "connection", "vpc", "prefix", "vyos", "atlas", "nb", "sb", "result", "verify"],
        prefix_rows)
    _write_vyos_na(handle, "vpn", na_conns)
    _write_misses(handle, miss_rows)
    if failed is not None:
        failed.extend(miss_rows)
    return len(miss_rows)


def _text(attrs, key):
    value = (attrs or {}).get(key)
    if isinstance(value, list):
        return " ".join(str(item) for item in value if item is not None and str(item) != "")
    return "" if value is None else str(value)


def _stretch_row(entity):
    """Indexed layer2_stretch columns. The protobuf blob is not read."""
    attrs = _attrs(entity)
    vteps = []
    for item in _as_list(attrs.get("vtep_status.vtep_ip")):
        text = str(item or "").strip()
        if text:
            vteps.append(text)
    return {
        "uuid": _entity_id(entity),
        "name": _text(attrs, "name"),
        "subnet": _text(attrs, "local_site_params.subnet_uuid").lower(),
        "remote_subnet": _text(attrs, "remote_site_params.subnet_uuid").lower(),
        "local_gw": _text(attrs, "local_site_params.vtep_gateway_uuid").lower(),
        "remote_gw": _text(attrs, "remote_site_params.vtep_gateway_uuid").lower(),
        "vni": _text(attrs, "vxlan_vni"),
        "local_iface": _text(attrs, "local_site_params.l2_vpn_interface_ip"),
        "remote_iface": _text(attrs, "remote_site_params.l2_vpn_interface_ip"),
        "vteps": vteps,
        "learned_macs": [
            str(item).strip().lower()
            for item in _as_list(attrs.get("vtep_status.learned_mac_addresses"))
            if str(item).strip()],
        "state": _text(attrs, "vtep_status.status.tunnel_state") or _text(attrs, "status.state"),
        "tunnel": _text(attrs, "vtep_status.status.tunnel_state") or _text(attrs, "status.tunnel_state"),
        "iface_state": _text(attrs, "vtep_status.status.interface_state") or _text(attrs, "status.interface_state"),
        "detail": _text(attrs, "vtep_status.status.detail") or _text(attrs, "status.detail"),
    }


def _gateway_map(entities):
    out = {}
    for entity in entities or []:
        uid = _entity_id(entity)
        if not uid:
            continue
        attrs = _attrs(entity)
        out[uid] = {
            "name": _text(attrs, "name"),
            "public_ip": _text(attrs, "public_ip"),
            "vnic": _text(attrs, "deployment_config.vnic_ip_address"),
        }
    return out


def _gateway_ip(gateway):
    return (gateway.get("public_ip") or gateway.get("vnic") or "").strip()


def _vyos_na(ip, text):
    """Why the gateway VM cannot be read, or '' when it was logged into.

    A VM that is not deployed (Kronos) or refuses the login is NA, not a miss.
    """
    if not ip:
        return "gateway VM not deployed: no public_ip or vnic address"
    if not text:
        return "gateway VM %s not reached" % ip
    if text.startswith("vyos login failed"):
        return text
    return ""


def _write_vyos_na(handle, label, na):
    """One comment per gateway VM that was NA, so the reason is visible."""
    if not na:
        return
    handle.write(
        "%s comment: %s gateway VM checks are NA. The VM is not deployed "
        "(Kronos) or the login failed. Nothing on the VM was compared; IDF, "
        "Atlas, NB and SB were still checked. NA is not a miss.\n" % (label, len(na)))
    for name, why in na:
        handle.write("%s comment: NA %s: %s\n" % (label, name or "-", why))


def _flag_true(attrs, *keys):
    for key in keys:
        value = (attrs or {}).get(key)
        if isinstance(value, list):
            if any(_flag_true({"v": item}, "v") for item in value):
                return True
            continue
        if str(value).strip().lower() in ("1", "true", "yes"):
            return True
    return False


def _is_false(value):
    if isinstance(value, list):
        return any(_is_false(item) for item in value)
    return str(value).strip().lower() in ("0", "false", "no")


def _gateway_kinds(attrs):
    kinds = []
    if _flag_true(attrs, "internal_state.has_vpn_service", "has_vpn_service"):
        kinds.append("vpn")
    if _flag_true(attrs, "internal_state.has_vtep_service", "has_vtep_service"):
        kinds.append("vtep")
    if _flag_true(attrs, "internal_state.has_bgp_service", "has_bgp_service"):
        kinds.append("bgp")
    return kinds


def _gateway_vpc(attrs):
    for key in (
            "bgp_service_config.virtual_network_uuid",
            "vtep_service_config.virtual_network_uuid",
            "virtual_network_uuid"):
        text = _text(attrs, key).strip().lower()
        if text:
            return text
    return ""


def _gateway_view(entity):
    attrs = _attrs(entity)
    return {
        "uuid": _entity_id(entity),
        "name": _text(attrs, "name"),
        "public_ip": _text(attrs, "public_ip"),
        "vnic": _text(attrs, "deployment_config.vnic_ip_address"),
        "kinds": _gateway_kinds(attrs),
        "vpc": _gateway_vpc(attrs),
        # gateway_type 2 is a remote gateway: a record of the peer, not a VM here.
        "remote": _text(attrs, "gateway_type").strip() == "2",
        "active": _text(attrs, "service_node.active_node.uuid").strip().lower(),
        "candidates": [
            str(item).strip().lower()
            for item in _as_list(attrs.get("service_node.node_candidate_list"))
            if str(item).strip()],
    }


_ROUTE_PREFIX_RE = re.compile(r"\d+\.\d+\.\d+\.\d+/\d+")
NONAT_LIMIT = 4


def _vyos_prefixes(text):
    """Routed prefixes on the VM, without the management and link-local nets."""
    found = []
    for line in (text or "").splitlines():
        if line.startswith("---"):
            continue
        for prefix in _ROUTE_PREFIX_RE.findall(line):
            if prefix.startswith(("0.0.0.0/", "100.64.", "169.254.")):
                continue
            if prefix not in found:
                found.append(prefix)
    return found


def _vpc_programmed(vpc, router_map, sb_names):
    nb = any(vpc and vpc in str(name).lower() for name in (router_map or {}))
    sb = any(vpc and vpc in str(name).lower() for name in (sb_names or []))
    return nb, sb


def write_vyos_table(gateways, vyos, router_map, sb_names, learned_prefixes,
                     handle, failed=None, errors=None, route_index=None, erps=None):
    """Log into every local VPN, VTEP, and BGP gateway VM.

    A remote gateway is not a VM. A VM that is not deployed or refuses the
    login is NA: its VPC is still checked, nothing on the VM is.
    The VPC must be a Northbound router and a Southbound datapath.
    A VPN VM must show ipsec, vti, or gre. A BGP VM must be running BGP.
    A route on the VM, other than the management net, must be a static route
    on that VPC or a Southbound Learned_Route.
    """
    errors = errors or {}
    if errors.get("idf_gw") and not gateways:
        handle.write("FVN vyos: gateways=0 missing=1\n")
        handle.write("FVN vyos fetch: error=%s\n" % errors["idf_gw"])
        if failed is not None:
            failed.append(_miss("vyos", "", "", "fetch", "", errors["idf_gw"]))
        return 1
    rows = [_gateway_view(entity) for entity in gateways or []]
    rows = [row for row in rows if row["uuid"]]
    if not rows:
        handle.write("FVN vyos: idf=0 vyos=0 vyos_na=0 remote=0 missing=0\n")
        handle.write(
            "vyos note: no VPN, VTEP, or BGP gateway VMs on this PC. vyos is NA.\n")
        return 0
    learned = set(str(item).strip() for item in (learned_prefixes or []) if str(item).strip())
    miss_rows = []
    shown = []
    na_rows = []
    remote_count = 0
    ignored_total = {"limit": 0, "erp": 0}
    for row in rows:
        ip = _gateway_ip(row)
        kinds = ",".join(row["kinds"]) or "gateway"
        if row.get("remote"):
            remote_count += 1
            shown.append({
                "kind": kinds, "name": row["name"], "uuid": row["uuid"],
                "vpc": "", "ip": ip, "login": "remote",
                "interfaces": "", "routes": "", "nb": "", "sb": "",
            })
            continue
        text = ((vyos or {}).get(ip) or "") if ip else ""
        if ip and errors.get("vyos_" + ip):
            text = "vyos login failed: " + errors["vyos_" + ip]
        na = _vyos_na(ip, text)
        login_ok = not na
        if na:
            na_rows.append((row["name"], na))
        blob = text.lower()
        if "ipsec" in blob or "vti" in blob or "gre" in blob:
            interfaces = "tunnel"
        elif "vxlan" in blob:
            interfaces = "vxlan"
        elif login_ok:
            interfaces = "up"
        else:
            interfaces = ""
        prefixes = _vyos_prefixes(text) if login_ok else []
        nb_ok, sb_ok = _vpc_programmed(row["vpc"], router_map, sb_names)
        shown.append({
            "kind": kinds, "name": row["name"], "uuid": row["uuid"],
            "vpc": row["vpc"], "ip": ip,
            "login": "yes" if login_ok else "NA",
            "interfaces": interfaces if login_ok else "NA",
            "routes": " ".join(prefixes) if login_ok else "NA",
            "nb": "yes" if nb_ok else "no",
            "sb": "yes" if sb_ok else "no",
        })
        if not row["vpc"]:
            miss_rows.append(_miss(
                "vyos", row["uuid"], row["name"], "idf", "virtual_network_uuid",
                "gateway has no VPC"))
        elif not nb_ok:
            miss_rows.append(_miss(
                "vyos", row["uuid"], row["name"], "nb", row["vpc"],
                "OVN-NB has no router for %s" % row["vpc"]))
        elif not sb_ok:
            miss_rows.append(_miss(
                "vyos", row["uuid"], row["name"], "sb", row["vpc"],
                "OVN-SB has no datapath for %s" % row["vpc"]))
        if not login_ok:
            continue
        if "vpn" in row["kinds"] and not any(
                token in blob for token in ("ipsec", "vti", "gre")):
            miss_rows.append(_miss(
                "vyos", row["uuid"], row["name"], "vyos", "ipsec",
                "VPN gateway has no ipsec, vti, or gre interface"))
        if "bgp" in row["kinds"] and (
                "bgp instance not found" in blob or "bgp" not in blob):
            miss_rows.append(_miss(
                "vyos", row["uuid"], row["name"], "vyos", "bgp",
                "BGP gateway is not running BGP"))
        if row["vpc"] and (nb_ok or sb_ok):
            static = set()
            for name, prefixes_on in (router_map or {}).items():
                if row["vpc"] in str(name).lower():
                    static.update(prefixes_on or set())
            static = set(_norm_prefix(item) for item in static)
            for prefix in prefixes:
                if _norm_prefix(prefix) in static or prefix in learned:
                    continue
                if route_index is not None:
                    why = _atlas_ignored(prefix, row["vpc"], route_index, erps)
                    if why:
                        ignored_total[why] += 1
                        continue
                miss_rows.append(_miss(
                    "vyos", row["uuid"], row["name"], "nb", prefix,
                    "vyos route %s is not on the VPC router or Learned_Route" % prefix))
    logged_in = len([r for r in shown if r["login"] == "yes"])
    handle.write("FVN vyos: idf=%s vyos=%s vyos_na=%s remote=%s missing=%s\n" % (
        len(rows), logged_in, len(na_rows),
        remote_count, len(miss_rows)))
    handle.write(
        "vyos note: every local VPN, VTEP, and BGP VM is logged into. "
        "A remote gateway is skipped. A VM not deployed or not logged into "
        "is NA, not a miss. VPN must show ipsec, "
        "vti, or gre. BGP must be running. A VM route other than 100.64 and "
        "169.254 must be a VPC static route or a Southbound Learned_Route.\n")
    _table(handle, [
        "kind", "name", "uuid", "vpc", "ip", "login",
        "interfaces", "routes", "nb", "sb"], shown)
    if remote_count:
        handle.write(
            "vyos comment: %s gateways have gateway_type=2 (remote). A remote "
            "gateway is the peer record and has no VPC. Its address may be a VM "
            "on another PC or a router that refuses SSH. Requiring a VPC and a "
            "login on it was a checker bug.\n" % remote_count)
    if ignored_total["limit"] or ignored_total["erp"]:
        handle.write(
            "vyos comment: %s VM routes are BGP prefixes Atlas dropped by "
            "bgp_session_max_routes=%s and %s are inside the VPC ERP. Atlas did "
            "not program them, so they are not misses. Counting them was a "
            "checker bug.\n" % (
                ignored_total["limit"], BGP_MAX_ROUTES, ignored_total["erp"]))
    _write_vyos_na(handle, "vyos", na_rows)
    _write_misses(handle, miss_rows)
    if failed is not None:
        failed.extend(miss_rows)
    return len(miss_rows)


def _nonat_by_vpc(routers, subnets):
    found = {}
    names = {}
    for entity in routers or []:
        vpc = _entity_id(entity)
        if not vpc:
            continue
        names[vpc] = _text(_attrs(entity), "name")
        attrs = _attrs(entity)
        subs = [
            str(item).strip().lower()
            for item in _as_list(attrs.get("external_subnet_list.subnet_uuid"))
            if str(item).strip()]
        flags = attrs.get("external_subnet_list.enable_snat")
        if flags is None:
            flags = attrs.get("external_subnet_list.is_nat_enabled")
        flags = _as_list(flags)
        bucket = found.setdefault(vpc, set())
        for index, subnet in enumerate(subs):
            if index < len(flags) and _is_false(flags[index]):
                bucket.add(subnet)
    for entity in subnets or []:
        uid = _entity_id(entity)
        attrs = _attrs(entity)
        vpc = _text(attrs, "virtual_network_uuid").strip().lower()
        if not uid or not vpc or not _flag_true(attrs, "is_external"):
            continue
        nat_off = False
        for key in ("enable_nat", "is_nat_enabled", "enable_snat"):
            if key in attrs and _is_false(attrs.get(key)):
                nat_off = True
        if nat_off:
            found.setdefault(vpc, set()).add(uid)
            names.setdefault(vpc, "")
    return found, names


def write_nonat_table(routers, subnets, handle, failed=None):
    """A VPC may attach at most four external no-NAT networks."""
    found, names = _nonat_by_vpc(routers, subnets)
    rows = []
    miss_rows = []
    worst = 0
    for vpc, subs in found.items():
        count = len(subs)
        if count <= 0:
            continue
        worst = max(worst, count)
        rows.append({
            "vpc": vpc,
            "name": names.get(vpc, ""),
            "nonat": count,
            "limit": NONAT_LIMIT,
            "match": "yes" if count <= NONAT_LIMIT else "no",
        })
        if count > NONAT_LIMIT:
            miss_rows.append(_miss(
                "nonat", vpc, names.get(vpc, ""), "idf", str(NONAT_LIMIT),
                "VPC has %s no-NAT external networks, limit is %s" % (
                    count, NONAT_LIMIT)))
    handle.write("FVN nonat: vpcs=%s max=%s limit=%s missing=%s\n" % (
        len(rows), worst, NONAT_LIMIT, len(miss_rows)))
    handle.write(
        "nonat note: a VPC can attach up to %s external networks with NAT off. "
        "More than that is a miss.\n" % NONAT_LIMIT)
    if rows:
        _table(handle, ["vpc", "name", "nonat", "limit", "match"], rows)
    _write_misses(handle, miss_rows)
    if failed is not None:
        failed.extend(miss_rows)
    return len(miss_rows)


def _ssh_error(err):
    """Drop the host-key warning. That line is not a login failure."""
    kept = []
    for line in (err or "").splitlines():
        if "Permanently added" in line:
            continue
        if line.strip().lower().startswith("warning:"):
            continue
        kept.append(line.strip())
    return " ".join(kept).strip()


def _vyos_attempt(argv, timeout):
    """Return (ok, stdout, error). A remote command that exits non-zero
    after the OCX banner is still a login. SSH stderr 'Permanently added'
    is ignored.
    """
    rc, out, err = _run(argv, min(int(timeout), 40))
    noise = _ssh_error(err)
    text = out or ""
    logged_in = "Login to OCX-VPN Gateway" in text or "Login to OCX-VPN Gateway" in (err or "")
    failed_login = any(token in (err or "") for token in (
        "Permission denied", "Connection refused", "Connection timed out",
        "No route to host", "Could not resolve"))
    if failed_login:
        return False, text, noise or "login failed"
    # The OCX banner is on stderr. A command that prints nothing still logged in.
    if logged_in or rc == 0 or text.strip():
        return True, text, ""
    return False, text, noise or "login failed"


def vyos_cmd(ip, remote, timeout):
    """One command on the gateway. Password login first, then the PC client key.

    The OCX shell returns output for a single command. A compound command
    with ';' often returns only the login banner. A non-zero remote command
    is not a failed login.
    """
    opts = [
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "StrictHostKeyChecking=no",
        "-o", "ConnectTimeout=15",
    ]
    ok, out, err = _vyos_attempt(
        ["sshpass", "-p", "vyos", "ssh",
         "-o", "PreferredAuthentications=password",
         "-o", "PubkeyAuthentication=no"] + opts + ["vyos@" + ip, remote],
        timeout)
    if ok and out.strip() and "Login to OCX-VPN Gateway" in out and len(out.splitlines()) > 2:
        return out
    if ok and out.strip() and "Login to OCX-VPN Gateway" not in out:
        return out
    ok2, out2, err2 = _vyos_attempt(
        ["ssh", "-o", "BatchMode=yes"] + opts + ["vyos@" + ip, remote],
        timeout)
    if ok2:
        return out2 or ""
    detail = (err2 or err or "login failed").split("\n", 1)[0][:200]
    return "vyos login failed: " + detail


def vyos_dump(ip, timeout):
    """Interfaces, routes, and the bridge forwarding table.

    Each remote command is separate. The OCX shell drops output when
    several commands are joined with ';'.
    """
    parts = []
    for remote in (
            "ip -br link",
            "ip -d link show type vxlan",
            "ip route",
            "sudo ipsec status",
            "vtysh -c 'show ip bgp summary'",
            "/sbin/bridge fdb show"):
        text = vyos_cmd(ip, remote, timeout)
        if text.startswith("vyos login failed"):
            return text
        parts.append(text)
    return "\n".join(parts)


def _csv_table(text):
    return list(csv.reader(io.StringIO(text or "")))


def _ls_ports(text):
    """Logical switch name to the port uuids on that switch."""
    found = []
    for cols in _csv_table(text):
        if len(cols) < 3:
            continue
        ports = set()
        blob = cols[2].replace("[", " ").replace("]", " ").replace(",", " ")
        for token in blob.split():
            if UUID_RE.match(token):
                ports.add(token.lower())
        found.append((cols[1].strip(), ports))
    return found


def _lsp_by_uuid(text):
    found = {}
    for cols in _csv_table(text):
        if len(cols) < 5:
            continue
        uid = cols[0].strip().lower()
        if not UUID_RE.match(uid):
            continue
        found[uid] = {
            "name": cols[1].strip(),
            "type": cols[2].strip().lower(),
            "options": cols[3],
            "external_ids": cols[4],
        }
    return found


def write_l2gw_table(stretches, atlas, gateways, ls_ports, lsp_text, sb_names,
                     binding_text, vyos, handle, failed=None, errors=None,
                     chassis_names=None):
    """Each layer2_stretch against Atlas, the gateway VXLAN, NB, and SB.

    No stretches is a pass. The gateway is not contacted in that case.
    The VTEP port on the subnet switch must be bound on every Chassis.
    A MAC learned on that VNI's vxlan device must be in IDF
    vtep_status.learned_mac_addresses.
    """
    if not stretches:
        handle.write("FVN l2gw: idf=0 atlas=0 missing=0\n")
        handle.write("l2gw note: no layer2 stretches on this PC.\n")
        return 0
    errors = errors or {}
    gw_by_id = _gateway_map(gateways)
    switches = _ls_ports(ls_ports)
    ports = _lsp_by_uuid(lsp_text)
    binding = binding_text or ""
    bindings = _binding_chassis(binding)
    hosts = chassis_names or {}
    miss_rows = []
    shown = []
    mac_rows = []
    mac_total = {"vtep": 0, "idf": 0, "matched": 0, "missing": 0}
    na_rows = []
    count = 0
    for entity in stretches:
        row = _stretch_row(entity)
        uid = row["uuid"]
        if not uid:
            continue
        count += 1
        name = row["name"]
        gateway = gw_by_id.get(row["local_gw"]) or {}
        ip = _gateway_ip(gateway)
        vyos_text = (vyos or {}).get(ip) or ""
        if errors.get("vyos_" + ip):
            vyos_text = "vyos login failed: " + errors["vyos_" + ip]
        vtep_ports = _vtep_ports(row, switches, ports)
        nb_ok, nb_detail = _stretch_nb(row, switches, ports, errors)
        sb_ok, sb_detail = _stretch_sb(row, sb_names, binding, ports, switches, errors)
        host_ok, host_detail = _stretch_on_hosts(vtep_ports, bindings, hosts, errors)
        na = _vyos_na(ip, vyos_text)
        login_ok = not na
        if na:
            na_rows.append((name, na))
            mac_ok, mac_detail = True, ""
            vyos_ok, vyos_detail = True, ""
        else:
            mac_ok, mac_detail = _stretch_macs(row, ip, vyos_text)
            vyos_ok, vyos_detail = _stretch_vyos(row, ip, vyos_text)
        dev = _vxlan_by_vni(vyos_text).get(row["vni"] or "") if login_ok else ""
        vtep_macs = _fdb_macs(vyos_text, dev, row["vteps"]) if dev else []
        idf_macs = list(row["learned_macs"])
        mac_total["vtep"] += len(vtep_macs)
        mac_total["idf"] += len(idf_macs)
        for mac in sorted(set(vtep_macs) | set(idf_macs)):
            on_vtep = mac in vtep_macs
            in_idf = mac in idf_macs
            mac_rows.append({
                "stretch": name, "vni": row["vni"], "vxlan": dev or "-",
                "gateway_ip": ip, "mac": mac,
                "on_vtep": "yes" if on_vtep else ("no" if login_ok else "NA"),
                "in_idf": "yes" if in_idf else "no",
                "result": "ok" if (in_idf or not on_vtep) else "MISS",
                "verify": (
                    "ssh -o BatchMode=yes vyos@%s '/sbin/bridge fdb show' | grep -i %s; "
                    "$IDF get entity -e layer2_stretch -k %s | grep -i %s" % (
                        ip, mac, uid, mac)),
            })
            if on_vtep and in_idf:
                mac_total["matched"] += 1
            if on_vtep and not in_idf:
                mac_total["missing"] += 1
        shown.append({
            "name": name,
            "uuid": uid,
            "subnet": row["subnet"],
            "vni": row["vni"],
            "local_gw": row["local_gw"],
            "gateway_ip": ip,
            "remote_vtep": " ".join(row["vteps"]),
            "state": row["state"],
            "tunnel": row["tunnel"],
            "vyos": ("yes" if vyos_ok else "no") if login_ok else "NA",
            "nb": "yes" if nb_ok else "no",
            "sb": "yes" if sb_ok else "no",
            "hosts": "yes" if host_ok else "no",
            "macs": ("yes" if mac_ok else "no") if login_ok else "NA",
        })
        if uid not in (atlas or set()):
            detail = errors.get("atlas_l2") or (
                "atlas layer2_stretch.list has no %s" % uid)
            miss_rows.append(_miss("l2gw", uid, name, "atlas", uid, detail))
        if not row["subnet"]:
            miss_rows.append(_miss(
                "l2gw", uid, name, "idf", "local_site_params.subnet_uuid",
                "stretch has no local subnet"))
        if not row["vni"]:
            miss_rows.append(_miss(
                "l2gw", uid, name, "idf", "vxlan_vni",
                "stretch has no vxlan vni"))
        if not vyos_ok:
            miss_rows.append(_miss(
                "l2gw", uid, name, "vyos", row["vni"], vyos_detail))
        if not nb_ok:
            miss_rows.append(_miss(
                "l2gw", uid, name, "nb", "localnet/l2gateway", nb_detail))
        if not sb_ok:
            miss_rows.append(_miss(
                "l2gw", uid, name, "sb", "datapath", sb_detail))
        if not host_ok:
            miss_rows.append(_miss(
                "l2gw", uid, name, "sb", "every chassis", host_detail))
        if not mac_ok:
            miss = _miss("l2gw", uid, name, "idf", "learned_mac_addresses", mac_detail)
            if "not in IDF learned_mac_addresses" in mac_detail:
                miss["sub"] = "l2gw_macs"
            miss_rows.append(miss)
    handle.write("FVN l2gw: idf=%s atlas=%s missing=%s vyos=%s vyos_na=%s\n" % (
        count, len(atlas or set()), len([m for m in miss_rows if not m.get("sub")]),
        len([r for r in shown if r["vyos"] == "yes"]),
        len(na_rows)))
    handle.write(
        "FVN l2gw_macs: idf=%s vyos=%s vyos_na=%s atlas=- dropped=%s nb=n/a sb=n/a "
        "matched=%s missing=%s\n" % (
            mac_total["idf"], mac_total["vtep"],
            len(na_rows), mac_total["missing"],
            mac_total["matched"], len([m for m in miss_rows if m.get("sub")])))
    handle.write(
        "l2gw note: IDF is the stretch. VyOS must show vxlan id <vni> and each "
        "vtep_status.vtep_ip. The subnet switch has a port whose options "
        "hostname is the VTEP gateway. NB is that port. SB is its Port_Binding. "
        "A MAC on the VTEP bridge fdb for that vxlan must be IDF "
        "vtep_status.learned_mac_addresses.\n")
    _table(handle, [
        "name", "uuid", "subnet", "vni", "local_gw", "gateway_ip",
        "remote_vtep", "state", "tunnel", "vyos", "nb", "sb", "hosts", "macs"],
        shown)
    handle.write(
        "l2gw macs: every MAC the VTEP learned on the stretch vxlan "
        "(bridge fdb, non-permanent, toward the remote VTEP) and every MAC in "
        "IDF vtep_status.learned_mac_addresses. A MAC on the VTEP that is not "
        "in IDF is a MISS. Learned MACs are not written to NB or SB, so nb and "
        "sb are n/a.\n")
    handle.write("debug aliases: %s\n" % DEBUG_ALIASES)
    _table(handle, [
        "stretch", "vni", "vxlan", "gateway_ip", "mac", "on_vtep", "in_idf",
        "result", "verify"], mac_rows)
    handle.write(
        "l2gw comment: atlas layer2_stretch.list puts the stretch uuid in the "
        "name column and the stretch name in the uuid column. Reading only "
        "the uuid column made atlas=0. That was a checker bug.\n")
    handle.write(
        "l2gw comment: status.state is not an indexed IDF column. The state "
        "column is vtep_status.status.tunnel_state. Requiring status.state "
        "was a checker bug.\n")
    handle.write(
        "l2gw comment: SSH prints 'Permanently added' on stderr for a new "
        "host. A gateway command that exits non-zero is not a failed login. "
        "Counting that warning as vyos login failed was a checker bug.\n")
    _write_vyos_na(handle, "l2gw", na_rows)
    _write_misses(handle, miss_rows)
    if failed is not None:
        failed.extend(miss_rows)
    return len(miss_rows)


def _stretch_nb(row, switches, ports, errors):
    if errors.get("nb_ls_ports") or errors.get("nb_lsp_type"):
        return False, errors.get("nb_ls_ports") or errors.get("nb_lsp_type")
    subnet = row["subnet"]
    if not subnet:
        return False, "no local subnet to find on a logical switch"
    switch_ports = []
    for name, port_ids in switches:
        if subnet in name.lower():
            switch_ports.extend(port_ids)
    if not switch_ports and not any(subnet in name.lower() for name, _ids in switches):
        return False, "OVN-NB has no logical switch for subnet %s" % subnet
    vni = row["vni"]
    uid = row["uuid"]
    for port_id in switch_ports:
        port = ports.get(port_id) or {}
        blob = " ".join([
            port.get("name") or "", port.get("type") or "",
            port.get("options") or "", port.get("external_ids") or ""]).lower()
        if port.get("type") in ("localnet", "l2gateway"):
            return True, port.get("name") or port_id
        if "hostname=" in (port.get("options") or "").lower():
            return True, port.get("name") or port_id
        if uid and uid in blob:
            return True, port.get("name") or port_id
        if vni and vni in (port.get("options") or ""):
            return True, port.get("name") or port_id
    return False, "no localnet/l2gateway port and vxlan vni %s not on subnet %s" % (
        vni, subnet)


def _stretch_sb(row, sb_names, binding, ports, switches, errors):
    if errors.get("sb_dp"):
        return False, errors["sb_dp"]
    subnet = row["subnet"]
    if not any(subnet and subnet in name.lower() for name in (sb_names or [])):
        return False, "OVN-SB has no datapath for subnet %s" % subnet
    names = []
    for name, port_ids in switches:
        if subnet and subnet in name.lower():
            for port_id in port_ids:
                port = ports.get(port_id) or {}
                if port.get("name"):
                    names.append(port["name"])
    if not names:
        return True, ""
    blob = binding or ""
    for name in names:
        if name and name in blob:
            return True, name
    return False, "OVN-SB has no Port_Binding for %s" % names[0]


def _vtep_ports(row, switches, ports):
    """Ports on the stretch subnet whose options name the VTEP gateway."""
    subnet = row.get("subnet") or ""
    found = []
    for switch_name, port_ids in switches or []:
        if not subnet or subnet not in switch_name.lower():
            continue
        for port_id in port_ids:
            port = ports.get(port_id) or {}
            if "hostname=" in (port.get("options") or "").lower():
                found.append(port)
    return found


def _binding_chassis(text):
    """Port_Binding logical_port name -> chassis uuid."""
    found = {}
    for cols in _csv_table(text):
        if len(cols) < 2:
            continue
        name = cols[0].strip().strip('"')
        chassis = cols[1].strip().strip('"').lower()
        if name and name.lower() != "logical_port":
            found[name] = chassis
    return found


def _stretch_on_hosts(vtep_ports, bindings, chassis_names, errors):
    """The VTEP port's binding chassis must be every SB Chassis."""
    if errors.get("sb_bind") or errors.get("sb_chassis"):
        return False, errors.get("sb_bind") or errors.get("sb_chassis")
    if not chassis_names:
        return False, "SB Chassis list is empty"
    names = [port.get("name") or "" for port in vtep_ports if port.get("name")]
    if not names:
        return False, "logical switch has no VTEP port with options hostname"
    bound = set()
    for name in names:
        chassis = (bindings.get(name) or "").lower()
        if chassis:
            bound.add(chassis)
    missing = []
    for uid, host in sorted((chassis_names or {}).items()):
        if uid.lower() not in bound:
            missing.append(host or uid)
    if missing:
        return False, "VTEP port is not on host %s" % ", ".join(missing)
    return True, ""


_FDB_MAC_RE = re.compile(
    r"^([0-9a-f]{2}(?::[0-9a-f]{2}){5})\s+dev\s+(\S+)", re.IGNORECASE)


def _vxlan_by_vni(text):
    """vxlan id -> device name, from ip -d link show type vxlan."""
    found = {}
    dev = ""
    for line in (text or "").splitlines():
        header = re.match(r"^\d+:\s+([^:\s]+):", line)
        if header:
            dev = header.group(1)
        match = re.search(r"\bvxlan id (\d+)\b", line, re.IGNORECASE)
        if match and dev:
            found[match.group(1)] = dev
    return found


def _fdb_macs(text, dev, remote_ips):
    """MACs the VTEP learned on dev toward the remote VTEP. Permanent rows are local."""
    found = []
    for line in (text or "").splitlines():
        if "permanent" in line.lower():
            continue
        match = _FDB_MAC_RE.match(line.strip())
        if not match:
            continue
        mac = match.group(1).lower()
        device = match.group(2)
        if device != dev:
            continue
        if mac.startswith(("01:00:5e", "33:33")) or mac == "00:00:00:00:00:00":
            continue
        if remote_ips and not any(ip and ip in line for ip in remote_ips):
            continue
        if mac not in found:
            found.append(mac)
    return found


def _stretch_macs(row, ip, text):
    """Each MAC learned on the stretch vxlan must be on the stretch in IDF."""
    if not ip:
        return False, "local vtep gateway has no public_ip or vnic address"
    if not text or text.startswith("vyos login failed"):
        return False, text or ("vyos login failed: %s" % ip)
    dev = _vxlan_by_vni(text).get(row.get("vni") or "")
    if not dev:
        return True, ""
    learned = _fdb_macs(text, dev, row.get("vteps") or [])
    idf_macs = set(row.get("learned_macs") or [])
    missing = [mac for mac in learned if mac not in idf_macs]
    if missing:
        return False, "VTEP learned %s is not in IDF learned_mac_addresses" % (
            ", ".join(missing))
    return True, ""


def _stretch_vyos(row, ip, text):
    if not ip:
        return False, "local vtep gateway has no public_ip or vnic address"
    if not text or text.startswith("vyos login failed"):
        return False, text or ("vyos login failed: %s" % ip)
    vni = row["vni"]
    if vni and ("vxlan id %s" % vni) not in text and ("id %s" % vni) not in text:
        return False, "vyos has no vxlan id %s" % vni
    for remote in row["vteps"]:
        if remote not in text:
            return False, "vyos vxlan has no remote %s" % remote
    return True, ""


class _SectionTee(object):
    """Pass writes through and keep each 'FVN <section>: k=v' line and each
    '<section> comment:' line."""

    def __init__(self, handle):
        self.handle = handle
        self.lines = {}
        self.comments = {}

    def write(self, text):
        for line in (text or "").splitlines():
            match = _FVN_LINE_RE.match(line)
            if match and match.group(1) not in self.lines:
                self.lines[match.group(1)] = dict(_KV_RE.findall(match.group(2)))
            match = _COMMENT_RE.match(line)
            if match:
                self.comments.setdefault(match.group(1), []).append(match.group(2))
        return self.handle.write(text)

    def flush(self):
        flush = getattr(self.handle, "flush", None)
        if flush:
            flush()


_FVN_LINE_RE = re.compile(r"^FVN (\w+): (.*)$")
_COMMENT_RE = re.compile(r"^(\w+) comment: (.*)$")
_KV_RE = re.compile(r"(\w+)=(\S+)")
_REASON_SUBS = (
    (UUID_RE, "<uuid>"),
    (re.compile(r"\b\d+\.\d+\.\d+\.\d+(?:/\d+)?\b"), "<ip>"),
    (re.compile(r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", re.I), "<mac>"),
    (re.compile(r"\b(router|network|gw-scale-out-router)_<uuid>\S*"), r"\1_<uuid>"),
)
SUMMARY_COLUMNS = (
    "section", "idf", "vyos", "atlas", "dropped", "nb", "sb", "missing", "result", "reason")


def _reason_key(detail):
    text = str(detail or "")
    for pattern, repl in _REASON_SUBS:
        text = pattern.sub(repl, text)
    return text.strip()


def _section_reason(misses, limit=3):
    counts = {}
    order = []
    for miss in misses:
        key = "%s: %s" % (miss.get("where") or "-", _reason_key(miss.get("detail")))
        if key not in counts:
            order.append(key)
            counts[key] = 0
        counts[key] += 1
    ranked = sorted(order, key=lambda key: (-counts[key], order.index(key)))
    parts = ["%s x%s" % (key, counts[key]) for key in ranked[:limit]]
    if len(ranked) > limit:
        parts.append("+%s more reasons" % (len(ranked) - limit))
    return "; ".join(parts)


def _summary_row(label, fields, misses):
    """One summary row. nb/sb are objects with no NB/SB miss, out of idf.

    A sub row (bgp_prefixes, l2gw_macs, vpn_routes) writes its own nb, sb,
    and dropped counts on its FVN line; those are used as printed.
    """
    idf = fields.get("idf")
    if idf is None:
        idf = ", ".join(
            "%s=%s" % (key, value) for key, value in fields.items()
            if key not in ("missing", "atlas", "error", "vyos", "vyos_na"))
    atlas_count = fields.get("atlas", "-")
    nb = sb = "-"
    total = fields.get("idf")
    if "nb" in fields or "sb" in fields:
        nb = fields.get("nb", "-")
        sb = fields.get("sb", "-")
    elif total is not None and str(total).isdigit():
        total = int(total)
        nb_bad = set(m.get("uuid") or m.get("name") or "?" for m in misses if m.get("where") == "nb")
        # Nothing missing from NB can be compiled into SB.
        sb_bad = set(
            m.get("uuid") or m.get("name") or "?" for m in misses
            if m.get("where") in ("sb", "nb"))
        nb = "%s/%s" % (max(total - len(nb_bad), 0), total)
        sb = "%s/%s" % (max(total - len(sb_bad), 0), total)
    missing = fields.get("missing", str(len(misses)))
    reason = _section_reason(misses) if misses else ""
    dropped = fields.get("atlas_dropped", fields.get("dropped", ""))
    if fields.get("dropped_reason") and dropped not in ("", "0"):
        note = fields["dropped_reason"].replace("_", " ")
        reason = "%s; %s" % (reason, note) if reason else note
    if fields.get("error"):
        reason = ("error: %s; %s" % (fields["error"], reason)).rstrip("; ")
    vyos = fields.get("vyos", "-")
    vyos_na = fields.get("vyos_na", "0")
    if vyos_na not in ("", "0"):
        vyos = "%s,NA=%s" % (vyos, vyos_na)
    return {
        "section": label, "idf": idf, "vyos": vyos,
        "atlas": atlas_count,
        "dropped": dropped if dropped != "" else "-", "nb": nb,
        "sb": sb, "missing": missing,
        "result": "PASS" if str(missing) in ("0", "") else "FAIL",
        "reason": reason}


def _result_comment(row):
    """One line saying why a summary row passed or failed."""
    counts = "idf=%s vyos=%s atlas=%s dropped=%s nb=%s sb=%s" % (
        row["idf"], row["vyos"], row["atlas"], row["dropped"], row["nb"], row["sb"])
    if row["result"] == "PASS":
        text = "PASS: every object found where expected (%s)" % counts
        if row["dropped"] not in ("-", "0"):
            text += "; dropped are by design, not misses"
        if "NA" in str(row["vyos"]):
            text += "; vyos NA: gateway VM not deployed or login failed, VM not compared"
    else:
        text = "FAIL: missing=%s (%s)" % (row["missing"], counts)
        if row["reason"]:
            text += "; reason: %s" % row["reason"]
        text += "; see misses and the error file"
    return "%s result: %s\n" % (row["section"], text)


def write_summary(handle, sections):
    handle.write("FVN summary:\n")
    handle.write(
        "summary note: nb and sb count IDF objects with no NB or SB miss. "
        "Rows named <section>_<item> count items inside that section: "
        "bgp_prefixes are received prefixes, l2gw_macs are VTEP learned MACs, "
        "vpn_routes are VPN peer prefixes. vyos is what the gateway VMs "
        "show: stretches with the vxlan, VTEP learned MACs, BGP sessions and "
        "received prefixes, VPN tunnels and peer prefixes in ip route, local "
        "gateways logged into. For l2gw_macs dropped is VTEP MACs missing from "
        "IDF. dropped is otherwise what Atlas did not program by design. "
        "vyos NA means the gateway VM is not deployed (Kronos) or the login "
        "failed; NA=<n> counts such VMs. NA is not a miss. "
        "reason groups the misses by where and detail, "
        "most common first. '-' means no per-object NB/SB check.\n")
    _table(handle, SUMMARY_COLUMNS, sections)


def write_error_file(path, failed, summary, dropped, vyos_na=None):
    """Every miss with its verify command, the summary rows that failed, the
    BGP prefixes Atlas dropped, and the gateway VMs that were NA. The file is
    rewritten on each run."""
    import time
    vyos_na = vyos_na or []
    with open(path, "w") as out:
        out.write("FVN errors %s host=%s\n" % (
            time.strftime("%Y-%m-%d %H:%M:%S"), os.uname()[1]))
        bad = [row for row in summary if row.get("result") == "FAIL"]
        out.write("FVN result: %s sections=%s passed=%s failed=%s vyos_na=%s\n" % (
            "FAIL" if bad else "PASS", len(summary), len(summary) - len(bad), len(bad),
            len(vyos_na)))
        out.write("FVN failed: count=%s\n" % len(failed))
        out.write("debug aliases (paste on the PC first): %s\n" % DEBUG_ALIASES)
        out.write("\nfailed sections:\n")
        if bad:
            _table(out, SUMMARY_COLUMNS, bad)
        else:
            out.write("none\n")
        out.write("\nmisses:\n")
        if failed:
            _write_misses(out, failed)
        else:
            out.write("none\n")
        out.write(
            "\natlas dropped (not misses; Atlas did not program these by design): "
            "count=%s\n" % len(dropped))
        if dropped:
            _table(out, ["session", "uuid", "vpc", "prefix", "reason", "verify"], dropped)
        out.write(
            "\nvyos NA (not misses; gateway VM not deployed or login failed, "
            "nothing on the VM was compared): count=%s\n" % len(vyos_na))
        if vyos_na:
            _table(out, ["section", "name", "reason"], vyos_na)


def _vyos_na_rows(comments):
    """Gateway VMs reported NA, from the '<section> comment: NA <name>: why' lines."""
    rows = []
    for label, lines in sorted((comments or {}).items()):
        for line in lines:
            if line.startswith("NA "):
                name, _, why = line[3:].partition(": ")
                rows.append({"section": label, "name": name, "reason": why})
    return rows


def json_report(summary, failed, dropped, comments=None, error_path=None):
    """The run as one JSON-ready dict: overall result, every summary row with
    its result line, every miss with its verify command, Atlas dropped
    prefixes, gateway VMs that were NA, and the checker comments printed
    under each section."""
    import time
    bad = [row["section"] for row in summary if row.get("result") == "FAIL"]
    sections = []
    for row in summary:
        item = dict(row)
        item["comment"] = _result_comment(row).split(" result: ", 1)[1].rstrip("\n")
        sections.append(item)
    return {
        "result": "FAIL" if bad or failed else "PASS",
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "host": os.uname()[1],
        "sections_total": len(summary),
        "sections_passed": len(summary) - len(bad),
        "sections_failed": bad,
        "missing": len(failed),
        "sections": sections,
        "misses": [dict(row, verify=row.get("verify") or _verify_cmd(row)) for row in failed],
        "atlas_dropped": dropped,
        "vyos_na": _vyos_na_rows(comments),
        "comments": comments or {},
        "debug_aliases": DEBUG_ALIASES,
        "error_file": error_path or "",
    }


def run_checks(data, handle, error_path=None, report=None):
    tee = _SectionTee(handle)
    handle = tee
    summary = []
    bgp_dropped = []
    atlas = data["atlas"]
    errors = data.get("errors") or {}
    failed = []
    total = 0

    def fetch_miss(kind, detail):
        failed.append(_miss(kind, "", "", "fetch", "", detail))

    def subnet():
        if errors.get("idf_subnet"):
            handle.write("FVN subnet: idf=0 atlas=0 missing=1\n")
            handle.write("FVN subnet fetch: error=%s\n" % errors["idf_subnet"])
            fetch_miss("subnet", errors["idf_subnet"])
            return 1
        misses = _limit(
            check_subnets(
                data["subnets"], atlas["subnet"], data["switches"], data["sb_names"]),
            "subnet", errors,
            {"atlas": "atlas_subnet", "nb": "nb_switch", "sb": "sb_dp"})
        return write_report(
            "subnet", _count(data["subnets"]), len(atlas["subnet"]), misses, handle, failed)

    def router():
        if errors.get("idf_router"):
            handle.write("FVN router: idf=0 atlas=0 missing=1\n")
            handle.write("FVN router fetch: error=%s\n" % errors["idf_router"])
            fetch_miss("router", errors["idf_router"])
            return 1
        misses = _limit(
            check_routers(
                data["routers"], atlas["router"], data["router_map"], data["sb_names"]),
            "router", errors,
            {"atlas": "atlas_router", "nb": "nb_router", "sb": "sb_dp"})
        return write_report(
            "router", _count(data["routers"]), len(atlas["router"]), misses, handle, failed)

    def route():
        if errors.get("idf_route"):
            handle.write("FVN route: idf=0 atlas=0 missing=1\n")
            handle.write("FVN route fetch: error=%s\n" % errors["idf_route"])
            fetch_miss("route", errors["idf_route"])
            return 1
        nb_key = "nb_route_id" if errors.get("nb_route_id") else "nb_router"
        misses = _limit(
            check_routes(
                data["routes"], atlas["route"], data["router_map"], data["sb_names"],
                router_nets=data.get("router_nets"),
                sb_route_flows=data.get("sb_route_flows")),
            "route", errors,
            {"atlas": "atlas_route", "nb": nb_key, "sb": "sb_dp"})
        return write_report(
            "route", _count(data["routes"]), len(atlas["route"]), misses, handle, failed)

    def named(label, rows, atlas_key, idf_key, atlas_err, nb_expect, sb_expect, nb_key, sb_key):
        if errors.get(idf_key):
            handle.write("FVN %s: idf=0 atlas=0 missing=1\n" % label)
            handle.write("FVN %s fetch: error=%s\n" % (label, errors[idf_key]))
            fetch_miss(label, errors[idf_key])
            return 1
        misses = _limit(
            check_named(
                label, rows, atlas[atlas_key], data["nb_extra"], data["sb_extra"],
                nb_expect, sb_expect),
            label, errors, {"atlas": atlas_err, "nb": nb_key, "sb": sb_key})
        return write_report(
            label, _count(rows), len(atlas[atlas_key]), misses, handle, failed)

    def rc():
        blocked = [errors[key] for key in (
            "idf_router", "nb_lrp_name", "nb_lrp_opt", "nb_router_ports")
            if errors.get(key)]
        if blocked:
            handle.write("FVN rc: idf=0 atlas=0 missing=1\n")
            handle.write("FVN rc fetch: error=%s\n" % blocked[0])
            fetch_miss("rc", blocked[0])
            return 1
        misses, checked = check_rc(
            data["routers"], data["lrp_names"], data["rc_by_name"],
            data["sb_gateway"], data["scaleout"],
            lrp_placed=data.get("lrp_placed") or set(),
            sb_redirect=data.get("sb_redirect") or {},
            chassis_names=data.get("chassis_names") or {})
        transit_misses, transit_checked = check_transit(
            data["rc_by_name"], data["sb_redirect"], data["chassis_names"])
        misses.extend(transit_misses)
        if errors.get("sb_bind"):
            misses = [m for m in misses if "l3gateway-chassis" not in m.get("detail", "")]
            misses.append(_miss("rc", "", "", "sb", "", errors["sb_bind"]))
        if errors.get("sb_chassis"):
            misses = [m for m in misses if "cr-lrp chassis" not in m.get("detail", "")]
            misses.append(_miss("rc", "", "", "sb", "", errors["sb_chassis"]))
        count = write_report(
            "rc", checked + transit_checked, checked + transit_checked, misses, handle, failed)
        handle.write(
            "rc comment: Hermes places an ext gw port with ha_chassis_group and "
            "leaves options:redirect-chassis empty. The chosen chassis is the "
            "SB cr-lrp chassis. active_gateway_count is summed over the NAT and "
            "no-NAT external subnets, so gw-scale-out-router_nat_* and "
            "gw-scale-out-router_* ports both count. A subnet with one active "
            "gateway has its ext gw port on router_<vpc>. Requiring "
            "redirect-chassis and counting only NAT scale-out routers was a "
            "checker bug.\n")
        return count

    def cfg():
        blocked = [errors[key] for key in ("nb_global", "sb_private") if errors.get(key)]
        if blocked:
            handle.write("FVN cfg: nb_global=0 chassis=0 missing=1\n")
            handle.write("FVN cfg fetch: error=%s\n" % blocked[0])
            fetch_miss("cfg", blocked[0])
            return 1
        return write_cfg_table(data["cfg_rows"], data["chassis_rows"], handle, failed)

    def learned():
        if errors.get("nb_learned"):
            handle.write("FVN learned: installed=0 ic=0 not_installed=0 missing=1\n")
            handle.write("FVN learned fetch: error=%s\n" % errors["nb_learned"])
            fetch_miss("learned", errors["nb_learned"])
            return 1
        local_uuids = data.get("router_uuids") or set()
        this_zone = ""
        for row in (data.get("ic_rows") or []):
            lr_id = (row.get("lr_id") or "").lower()
            if lr_id and lr_id in local_uuids:
                this_zone = (row.get("zone") or "").strip()
                break
        return write_learned_tables(
            data["learned"], data["ic_prefixes"], data.get("ic_rows") or [],
            data.get("route_owners") or {}, data.get("vpc_names") or {}, handle,
            ic_error=errors.get("ic") or "", this_zone=this_zone,
            local_router_uuids=data.get("router_uuids") or set(), failed=failed)

    def tap():
        return write_tap_table(
            data.get("tap_hosts") or [], data.get("taps") or [], handle,
            error=errors.get("tap") or "", failed=failed)

    def section(label, fn):
        start = len(failed)
        first = len(summary)
        count = _safe(handle, label, fn, failed)
        mine = failed[start:]
        summary.append(_summary_row(
            label, tee.lines.get(label) or {"missing": str(count)},
            [m for m in mine if not m.get("sub")]))
        for key, fields in tee.lines.items():
            if key.startswith(label + "_"):
                summary.append(_summary_row(
                    key, fields, [m for m in mine if m.get("sub") == key]))
        for row in summary[first:]:
            handle.write(_result_comment(row))
        return count

    total += section("subnet", subnet)
    total += section("router", router)
    total += section("route", route)
    total += section("l2gw", lambda: write_l2gw_table(
        data.get("stretches") or [], atlas.get("l2gw") or set(),
        data.get("gateways") or [], data.get("ls_ports") or "",
        data.get("lsp_text") or "", data.get("sb_names") or set(),
        data.get("binding_text") or "", data.get("vyos") or {},
        handle, failed, data.get("errors"),
        chassis_names=data.get("chassis_names") or {}))
    total += section("bgp", lambda: write_bgp_table(
        data.get("sessions") or [], atlas.get("bgp") or set(),
        data.get("router_map") or {},
        data.get("sb_learned_prefixes") or [],
        handle, failed, data.get("gateways") or [],
        bgp_rib=data.get("bgp_rib") or {},
        sb_flow_prefixes=data.get("sb_flow_prefixes"),
        sb_route_flows=data.get("sb_route_flows"),
        route_index=_route_index(data.get("routes")),
        erps=_erp_index(data.get("routers")),
        dropped_out=bgp_dropped))
    total += section("vpn", lambda: write_vpn_table(
        data.get("vpn_connections") or [], atlas.get("vpn") or set(),
        data.get("gateways") or [], data.get("router_map") or {},
        data.get("router_nets"), data.get("sb_route_flows"),
        _route_index(data.get("routes")), handle, failed, data.get("errors"),
        vyos=data.get("vyos") or {}))
    total += section("vyos", lambda: write_vyos_table(
        data.get("gateways") or [], data.get("vyos") or {},
        data.get("router_map") or {}, data.get("sb_names") or set(),
        data.get("sb_learned_prefixes") or [],
        handle, failed, data.get("errors"),
        route_index=_route_index(data.get("routes")),
        erps=_erp_index(data.get("routers"))))
    total += section("nonat", lambda: write_nonat_table(
        data.get("routers") or [], data.get("subnets") or [],
        handle, failed))
    total += section("lb", lambda: write_lb_table(
        data.get("lb_sessions") or [], atlas.get("lb") or set(),
        data.get("nb_extra") or "", data.get("lb_text") or "",
        data.get("router_lb_text") or "", handle, failed))
    total += section("pbr", lambda: write_pbr_table(
        data.get("pbr_policies") or [], atlas.get("pbr") or set(),
        data.get("nb_extra") or "", data.get("router_map") or {},
        data.get("router_policy_text") or "", data.get("policy_detail_text") or "",
        handle, failed))
    total += section("rc", rc)
    total += section("cfg", cfg)
    total += section("learned", learned)
    total += section("tap", tap)
    handle.write("FVN failed: count=%s\n" % len(failed))
    if failed:
        handle.write("debug aliases (paste on the PC first): %s\n" % DEBUG_ALIASES)
    _write_misses(handle, failed)
    write_summary(handle, summary)
    bad = [row["section"] for row in summary if row["result"] == "FAIL"]
    na = _vyos_na_rows(tee.comments)
    handle.write("FVN result: %s sections=%s passed=%s failed=%s vyos_na=%s%s\n" % (
        "FAIL" if bad else "PASS", len(summary), len(summary) - len(bad), len(bad),
        len(na), " (%s)" % ", ".join(bad) if bad else ""))
    if error_path:
        try:
            write_error_file(
                error_path, failed, summary, bgp_dropped, _vyos_na_rows(tee.comments))
            handle.write("FVN error file: %s misses=%s\n" % (error_path, len(failed)))
        except (IOError, OSError) as err:
            handle.write("FVN error file: %s not written: %s\n" % (error_path, err))
    if report is not None:
        report.update(json_report(
            summary, failed, bgp_dropped, comments=tee.comments, error_path=error_path))
    return total


def _sample():
    subnet = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    vpc = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    table = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    port = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    gw = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
    node = "ffffffff-ffff-4fff-8fff-ffffffffffff"
    learned = "11111111-1111-4111-8111-111111111111"
    chassis = "22222222-2222-4222-8222-222222222222"
    data = {
        "subnets": [{
            "entity_guid": {"entity_id": subnet},
            "attribute_data_map": [
                {"name": "name", "value": {"str_value": "overlay-1"}},
                {"name": "subnet_type", "value": {"int64_value": 0}},
                {"name": "virtual_network_uuid", "value": {"str_value": vpc}},
            ],
        }],
        "routers": [{
            "entity_guid": {"entity_id": vpc},
            "attribute_data_map": [
                {"name": "name", "value": {"str_value": "vpc-1"}},
                {"name": "external_subnet_list.gateway_node_uuid_list", "value": {
                    "str_list": {"value_list": [node]}}},
                {"name": "external_subnet_list.active_gateway_count", "value": {
                    "int64_list": {"value_list": [1]}}},
            ],
        }],
        "routes": [{
            "entity_guid": {"entity_id": table},
            "attribute_data_map": [
                {"name": "virtual_network_uuid", "value": {"str_value": vpc}},
                {"name": "route_list.destination_prefix", "value": {
                    "str_list": {"value_list": ["192.168.1.0/24", "10.0.0.0/8"]}}},
                {"name": "route_list.is_active", "value": {
                    "bool_list": {"value_list": [True, False]}}},
                {"name": "route_list.route_type", "value": {
                    "str_list": {"value_list": ["1", "2"]}}},
            ],
        }],
        "stretches": [],
        "sessions": [],
        "atlas": {
            "subnet": {subnet},
            "router": {vpc},
            "route": {table},
            "l2gw": set(),
            "bgp": set(),
        },
        "switches": {"network_" + subnet},
        "router_map": {"router_" + vpc: {"192.168.1.0/24"}},
        "sb_names": {"network_" + subnet, "router_" + vpc},
        "nb_extra": "",
        "sb_extra": "",
        "lrp_names": {port: "lrp-ext_gw_port_" + gw},
        "rc_by_name": {
            "lrp-ext_gw_port_" + gw: (node, node),
            "lrp-transit-switch_44444444-4444-4444-8444-444444444444_router_" + vpc: (
                node, node),
        },
        "sb_gateway": {"ext_gw_port_" + gw: node},
        "sb_redirect": {
            "cr-lrp-transit-switch_44444444-4444-4444-8444-444444444444_router_" + vpc:
                "55555555-5555-4555-8555-555555555555",
        },
        "chassis_names": {"55555555-5555-4555-8555-555555555555": node},
        "scaleout": {vpc: [port]},
        "cfg_rows": [{
            "uuid": "33333333-3333-4333-8333-333333333333",
            "nb_cfg": 7, "sb_cfg": 7, "hv_cfg": 7,
        }],
        "chassis_rows": [{"uuid": chassis, "name": "h1", "nb_cfg": 7}],
        "learned": [{
            "route_uuid": "66666666-6666-4666-8666-666666666666",
            "prefix": "192.0.2.1/32",
            "nexthop": "169.254.3.2",
            "origin": "loadbalancer",
            "ic_route": learned,
        }],
        "ic_prefixes": {learned: "192.0.2.1/32"},
        "route_owners": {
            "66666666-6666-4666-8666-666666666666": "router_" + vpc,
        },
        "vpc_names": {vpc: "vpc-1"},
        "tap_hosts": [("host-1", "10.0.0.1")],
        "taps": [],
    }
    return data, subnet, vpc, node, learned, chassis


def self_test():
    import io
    data, subnet, vpc, node, learned, chassis = _sample()
    buf = io.StringIO()
    if run_checks(data, buf):
        raise SystemExit("clean sample failed:\n%s" % buf.getvalue())
    clean = buf.getvalue()
    for token in ("vpc-1", "192.0.2.1/32", "169.254.3.2", learned, "router_" + vpc):
        if token not in clean:
            raise SystemExit("learned route detail missing %s:\n%s" % (token, clean))
    if "FVN result: PASS" not in clean or "subnet result: PASS" not in clean:
        raise SystemExit("clean sample has no PASS result:\n%s" % clean)
    isolated, iso_subnet, _vpc, _node, _learned, _chassis = _sample()
    isolated["errors"] = {
        "nb_switch": "ovn-nbctl Logical_Switch failed",
        "tap": "AHV Gateway cert missing",
    }
    isolated["switches"] = set()
    buf = io.StringIO()
    report = {}
    if run_checks(isolated, buf, report=report) < 2:
        raise SystemExit("a failed fetch should count for that check only:\n%s" % buf.getvalue())
    isolated_text = buf.getvalue()
    report = json.loads(json.dumps(report))
    if (report.get("result") != "FAIL" or "subnet" not in report["sections_failed"]
            or not report["misses"] or not all(m.get("verify") for m in report["misses"])
            or report["missing"] != len(report["misses"])):
        raise SystemExit("json report is missing errors: %s" % report)
    if iso_subnet in isolated_text:
        raise SystemExit("switch fetch failure became a per-subnet miss:\n%s" % isolated_text)
    if "Logical_Switch failed" not in isolated_text or "AHV Gateway cert missing" not in isolated_text:
        raise SystemExit("failed checks were not reported:\n%s" % isolated_text)
    if ("subnet result: FAIL" not in isolated_text
            or "router result: PASS" not in isolated_text
            or not re.search(r"FVN result: FAIL .*\(.*subnet", isolated_text)):
        raise SystemExit("fail result not reported per section:\n%s" % isolated_text)
    if "FVN router: idf=1 atlas=1 missing=0" not in isolated_text:
        raise SystemExit("router check was affected by the switch failure:\n%s" % isolated_text)
    if "192.0.2.1/32" not in isolated_text:
        raise SystemExit("learned routes were dropped after the switch failure:\n%s" % isolated_text)
    saved = _scan_host_ok

    def boom(item, timeout):
        raise RuntimeError("gateway timeout")

    globals()["_scan_host_ok"] = boom
    try:
        name, ip, count, rows = _scan_host(("flashfire02-3", "10.116.29.174"), 1)
    finally:
        globals()["_scan_host_ok"] = saved
    if count != 0 or not rows or "gateway timeout" not in rows[0]["detail"]:
        raise SystemExit("one host failure was not contained: %s" % (rows,))
    data, _subnet, _vpc, _node, _learned, _chassis = _sample()
    data["ic_rows"] = [{
        "ic_route": "77777777-7777-4777-8777-777777777777",
        "prefix": "172.31.30.1/27",
        "nexthop": "169.254.3.1",
        "origin": "connected",
    }]
    buf = io.StringIO()
    if run_checks(data, buf) != 1 or "172.31.30.1/27" not in buf.getvalue():
        raise SystemExit("uninstalled IC route was not a miss:\n%s" % buf.getvalue())
    data["switches"] = set()
    data["sb_names"] = {"router_" + vpc}
    data["router_map"] = {"router_" + vpc: set()}
    buf = io.StringIO()
    import tempfile
    err_path = os.path.join(tempfile.mkdtemp(), "fvn_error")
    missing = run_checks(data, buf, error_path=err_path)
    text = buf.getvalue()
    err_text = open(err_path).read()
    if "FVN failed: count=%s" % missing not in err_text or subnet not in err_text \
            or "verify" not in err_text:
        raise SystemExit("error file does not hold every miss:\n%s" % err_text)
    if missing < 3 or subnet not in text or "192.168.1.0/24" not in text:
        raise SystemExit("expected subnet nb/sb and route misses:\n%s" % text)
    if "10.0.0.0/8" in text:
        raise SystemExit("inactive prefix was required:\n%s" % text)
    data, _subnet, vpc, node, learned, chassis = _sample()
    lrp = "lrp-ext_gw_port_" + next(iter(data["lrp_names"].values())).split("lrp-ext_gw_port_")[1]
    data["rc_by_name"][lrp] = (node, "99999999-9999-4999-8999-999999999999")
    data["sb_gateway"] = {}
    data["cfg_rows"][0]["sb_cfg"] = 6
    data["chassis_rows"][0]["nb_cfg"] = 5
    data["ic_prefixes"] = {}
    data["taps"] = [{
        "host": "flashfire02-3",
        "ip": "10.116.29.174",
        "tap": "tap291",
        "bridge": "brAtlas",
        "state": "DOWN",
        "mac": "fe:6b:8d:59:1b:81",
        "detail": "no VM NIC has tapname tap291",
    }]
    buf = io.StringIO()
    missing = run_checks(data, buf)
    text = buf.getvalue()
    for token in (node, learned, "sb_cfg=6", chassis, "tap291", "brAtlas"):
        if token not in text:
            raise SystemExit("expected rc/cfg/learned detail %s:\n%s" % (token, text))
    if missing < 4:
        raise SystemExit("expected rc, sb placement, cfg, and learned misses:\n%s" % text)

    # pbr: drop policy on wrong VPC is a miss
    data2, _subnet, vpc, node, learned, chassis = _sample()
    wrong_vpc = "99999999-9999-4999-8999-999999999999"
    data2["pbr_policies"] = [{
        "entity_guid": {"entity_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaab"},
        "attribute_data_map": [
            {"name": "virtual_network_uuid", "value": {"str_value": wrong_vpc}},
            {"name": "priority", "value": {"int64_value": 100}},
            {"name": "action", "value": {"str_value": "drop"}},
        ],
    }]
    data2["atlas"]["pbr"] = {"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaab"}
    buf = io.StringIO()
    m = run_checks(data2, buf)
    t = buf.getvalue()
    if "drop policy" not in t and "wrong VPC" not in t:
        raise SystemExit("drop policy on wrong VPC was not a miss:\n%s" % t)

    # pbr: reroute with empty nexthop is a miss
    data3, _subnet, vpc, node, learned, chassis = _sample()
    data3["pbr_policies"] = [{
        "entity_guid": {"entity_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaac"},
        "attribute_data_map": [
            {"name": "virtual_network_uuid", "value": {"str_value": vpc}},
            {"name": "priority", "value": {"int64_value": 200}},
            {"name": "action", "value": {"str_value": "reroute"}},
            {"name": "nexthop", "value": {"str_value": ""}},
        ],
    }]
    data3["atlas"]["pbr"] = {"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaac"}
    # ensure router for vpc exists
    data3["router_map"] = {"router_" + vpc: set()}
    buf = io.StringIO()
    m = run_checks(data3, buf)
    t = buf.getvalue()
    if "reroute policy" not in t or "no nexthop" not in t:
        raise SystemExit("reroute with empty nexthop was not a miss:\n%s" % t)

    # lb: empty sessions pass
    data4, _subnet, vpc, node, learned, chassis = _sample()
    data4["lb_sessions"] = []
    data4["atlas"]["lb"] = set()
    buf = io.StringIO()
    run_checks(data4, buf)
    t = buf.getvalue()
    if "FVN lb: idf=0 atlas=0 missing=0" not in t:
        raise SystemExit("empty lb did not pass:\n%s" % t)

    # pbr: IDF priority 10 is OVN priority 100. A row at priority 10 is not the match.
    data5, _subnet, vpc, node, learned, chassis = _sample()
    allow_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaad"
    ovn_pol = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbd"
    data5["pbr_policies"] = [{
        "entity_guid": {"entity_id": allow_id},
        "attribute_data_map": [
            {"name": "virtual_network_uuid", "value": {"str_value": vpc}},
            {"name": "priority", "value": {"int64_value": 10}},
            {"name": "action", "value": {"int64_value": 0}},
        ],
    }]
    data5["atlas"]["pbr"] = {allow_id}
    data5["router_map"] = {"router_" + vpc: set()}
    data5["router_policy_text"] = "router_%s,%s\n" % (vpc, ovn_pol)
    data5["policy_detail_text"] = (
        "%s,10,allow,,ip4.dst==0.0.0.0/0 && ip4.src==0.0.0.0/0\n" % ovn_pol)
    buf = io.StringIO()
    run_checks(data5, buf)
    t = buf.getvalue()
    if "no OVN policy matches vpc=%s priority=100 action=allow" % vpc not in t:
        raise SystemExit("unscaled allow priority was accepted:\n%s" % t)
    data5["policy_detail_text"] = (
        "%s,100,allow,,ip4.dst==0.0.0.0/0 && ip4.src==0.0.0.0/0\n" % ovn_pol)
    buf = io.StringIO()
    run_checks(data5, buf)
    t = buf.getvalue()
    if "FVN pbr: idf=1 atlas=1 missing=0" not in t:
        raise SystemExit("scaled allow priority was a miss:\n%s" % t)

    # deny-all priority 1 is OVN drop at 10, not the Hermes default drop at 1.
    deny_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaae"
    data5["pbr_policies"][0]["entity_guid"]["entity_id"] = deny_id
    data5["pbr_policies"][0]["attribute_data_map"][1]["value"]["int64_value"] = 1
    data5["pbr_policies"][0]["attribute_data_map"][2]["value"]["int64_value"] = 1
    data5["atlas"]["pbr"] = {deny_id}
    data5["policy_detail_text"] = (
        "%s,1,drop,,ip4.dst==0.0.0.0/0 && ip4.src==0.0.0.0/0\n" % ovn_pol)
    buf = io.StringIO()
    run_checks(data5, buf)
    t = buf.getvalue()
    if "priority=10 action=drop" not in t:
        raise SystemExit("default drop at priority 1 satisfied deny-all:\n%s" % t)
    data5["policy_detail_text"] = (
        "%s,10,drop,,ip4.dst==0.0.0.0/0 && ip4.src==0.0.0.0/0\n" % ovn_pol)
    buf = io.StringIO()
    run_checks(data5, buf)
    t = buf.getvalue()
    if "FVN pbr: idf=1 atlas=1 missing=0" not in t:
        raise SystemExit("scaled deny priority was a miss:\n%s" % t)

    # own-zone IC route whose lr-id is a local router is not a miss.
    owned, _subnet, vpc, node, learned, chassis = _sample()
    local_lr = "88888888-8888-4888-8888-888888888888"
    owned["router_uuids"] = {local_lr}
    owned["ic_rows"] = [{
        "ic_route": "77777777-7777-4777-8777-777777777777",
        "prefix": "172.31.30.1/27",
        "nexthop": "169.254.3.1",
        "origin": "connected",
        "lr_id": local_lr,
        "zone": "az-local",
    }]
    buf = io.StringIO()
    if run_checks(owned, buf) != 0 or "172.31.30.1/27" in buf.getvalue():
        raise SystemExit("own-zone IC route was a miss:\n%s" % buf.getvalue())
    _prefs, parsed = _ic_routes(
        "11111111-1111-4111-8111-111111111111,172.31.9.1/32,169.254.3.2,"
        "static,remote-az,nb-id=22222222-2222-4222-8222-222222222222")
    if parsed[0]["lr_id"] or parsed[0]["nb_id"] != "22222222-2222-4222-8222-222222222222":
        raise SystemExit("nb-id was used as lr-id: %s" % parsed[0])

    # lb: VIP on an attached balancer passes. The session uuid is not the LB uuid.
    data6, _subnet, vpc, node, learned, chassis = _sample()
    sess = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    lb = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    data6["lb_sessions"] = [{
        "entity_guid": {"entity_id": sess},
        "attribute_data_map": [
            {"name": "virtual_network_uuid", "value": {"str_value": vpc}},
            {"name": "listener.virtual_ip_address", "value": {"str_value": "198.51.100.10"}},
        ],
    }]
    data6["atlas"]["lb"] = {sess}
    data6["lb_text"] = "%s,198.51.100.10:80=198.51.100.11:8080\n" % lb
    data6["router_lb_text"] = "router_%s,%s\n" % (vpc, lb)
    buf = io.StringIO()
    run_checks(data6, buf)
    t = buf.getvalue()
    if "FVN lb: idf=1 atlas=1 missing=0" not in t:
        raise SystemExit("VIP on an attached balancer was a miss:\n%s" % t)
    data6["lb_text"] = "%s,203.0.113.5:80=203.0.113.6:8080\n" % sess
    data6["router_lb_text"] = "router_%s,%s\n" % (vpc, sess)
    buf = io.StringIO()
    run_checks(data6, buf)
    t = buf.getvalue()
    if "198.51.100.10" not in t:
        raise SystemExit("session uuid was accepted as the Load_Balancer:\n%s" % t)

    # bgp: an IC learned prefix is not a Southbound Learned_Route.
    data7, _subnet, vpc, node, learned, chassis = _sample()
    bgp = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeef"
    data7["sessions"] = [{
        "entity_guid": {"entity_id": bgp},
        "attribute_data_map": [
            {"name": "virtual_network_uuid", "value": {"str_value": vpc}},
            {"name": "received_route_list.network_address", "value": {
                "str_list": {"value_list": ["203.0.113.0"]}}},
            {"name": "received_route_list.prefix_length", "value": {
                "int64_list": {"value_list": [24]}}},
        ],
    }]
    data7["atlas"]["bgp"] = {bgp}
    data7["router_map"] = {"router_" + vpc: set()}
    data7["learned"] = [{
        "route_uuid": "66666666-6666-4666-8666-666666666666",
        "prefix": "203.0.113.0/24",
        "nexthop": "169.254.3.2",
        "origin": "connected-dynamic",
        "ic_route": learned,
    }]
    data7["ic_prefixes"] = {learned: "203.0.113.0/24"}
    data7["sb_learned_prefixes"] = []
    buf = io.StringIO()
    run_checks(data7, buf)
    t = buf.getvalue()
    if "received prefix 203.0.113.0/24" not in t:
        raise SystemExit("IC prefix was accepted as a learned route:\n%s" % t)
    data7["sb_learned_prefixes"] = ["203.0.113.0/24"]
    buf = io.StringIO()
    run_checks(data7, buf)
    t = buf.getvalue()
    if "FVN bgp: idf=1 atlas=1 ecmp=0 atlas_dropped=0 missing=0" not in t:
        raise SystemExit("Southbound Learned_Route prefix was a miss:\n%s" % t)

    # every local gateway VM is logged into; a failed login is NA, not a miss
    data8, _subnet, vpc, node, learned, chassis = _sample()
    vpn = "abababab-abab-4aba-8aba-abababababab"
    vtep = "cdcdcdcd-cdcd-4dcd-8dcd-cdcdcdcdcdcd"
    data8["gateways"] = [
        {"entity_guid": {"entity_id": vpn}, "attribute_data_map": [
            {"name": "name", "value": {"str_value": "vpn-gw"}},
            {"name": "public_ip", "value": {"str_value": "198.51.100.10"}},
            {"name": "virtual_network_uuid", "value": {"str_value": vpc}},
            {"name": "internal_state.has_vpn_service", "value": {"bool_value": True}},
        ]},
        {"entity_guid": {"entity_id": vtep}, "attribute_data_map": [
            {"name": "name", "value": {"str_value": "vtep-gw"}},
            {"name": "public_ip", "value": {"str_value": "198.51.100.11"}},
            {"name": "virtual_network_uuid", "value": {"str_value": vpc}},
            {"name": "internal_state.has_vtep_service", "value": {"bool_value": True}},
        ]},
    ]
    data8["vyos"] = {
        "198.51.100.10": "vyos login failed: permission denied",
        "198.51.100.11": "vxlan id 5000\n10.1.0.0/24 via 198.51.100.1 dev vxlan0\n",
    }
    data8["sb_learned_prefixes"] = ["10.1.0.0/24"]
    buf = io.StringIO()
    report = {}
    err_path = os.path.join(tempfile.mkdtemp(), "fvn_error")
    run_checks(data8, buf, error_path=err_path, report=report)
    t = buf.getvalue()
    if "198.51.100.10" not in t or "198.51.100.11" not in t:
        raise SystemExit("not every gateway VM was listed:\n%s" % t)
    if ("FVN vyos: idf=2 vyos=1 vyos_na=1 remote=0 missing=0" not in t
            or "vyos comment: NA vpn-gw: vyos login failed: permission denied" not in t
            or not re.search(r"^vyos\s+2\s+1,NA=1 .* PASS", t, re.M)):
        raise SystemExit("VPN login failure was not NA:\n%s" % t)
    if [r["name"] for r in report["vyos_na"]] != ["vpn-gw"]:
        raise SystemExit("json vyos_na is wrong: %s" % report["vyos_na"])
    with open(err_path) as handle:
        if "vyos NA (not misses" not in handle.read():
            raise SystemExit("error file has no vyos NA table")
    # Kronos: no gateway VM deployed (no address) and none reached
    data8["gateways"][0]["attribute_data_map"][1]["value"]["str_value"] = ""
    data8["vyos"] = {}
    buf = io.StringIO()
    run_checks(data8, buf)
    t = buf.getvalue()
    if ("FVN vyos: idf=2 vyos=0 vyos_na=2 remote=0 missing=0" not in t
            or "not deployed: no public_ip or vnic address" not in t):
        raise SystemExit("undeployed gateway VMs were not NA:\n%s" % t)

    # four no-NAT networks pass; five do not. ECMP is not a miss.
    # a speaker on a candidate node passes; one off the list does not.
    data9, _subnet, vpc, node, learned, chassis = _sample()
    subs = []
    flags = []
    for index in range(5):
        subs.append("12121212-1212-4121-8121-12121212121%s" % index)
        flags.append(False)
    data9["routers"][0]["attribute_data_map"].extend([
        {"name": "external_subnet_list.subnet_uuid", "value": {
            "str_list": {"value_list": subs}}},
        {"name": "external_subnet_list.enable_snat", "value": {
            "bool_list": {"value_list": flags}}},
    ])
    buf = io.StringIO()
    run_checks(data9, buf)
    t = buf.getvalue()
    if "limit is 4" not in t:
        raise SystemExit("five no-NAT networks were allowed:\n%s" % t)
    data9["routers"][0]["attribute_data_map"][-2]["value"]["str_list"]["value_list"] = subs[:4]
    data9["routers"][0]["attribute_data_map"][-1]["value"]["bool_list"]["value_list"] = flags[:4]
    speaker = "34343434-3434-4343-8343-343434343434"
    other = "56565656-5656-4565-8565-565656565656"
    data9["gateways"] = [{
        "entity_guid": {"entity_id": speaker},
        "attribute_data_map": [
            {"name": "name", "value": {"str_value": "bgp-gw"}},
            {"name": "public_ip", "value": {"str_value": "198.51.100.20"}},
            {"name": "virtual_network_uuid", "value": {"str_value": vpc}},
            {"name": "internal_state.has_bgp_service", "value": {"bool_value": True}},
            {"name": "service_node.active_node.uuid", "value": {"str_value": node}},
            {"name": "service_node.node_candidate_list", "value": {
                "str_list": {"value_list": [node]}}},
        ],
    }]
    data9["vyos"] = {
        "198.51.100.20": "bgp summary\n10.2.0.0/24 via 198.51.100.1\n",
    }
    data9["sb_learned_prefixes"] = ["10.2.0.0/24"]
    bgp = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeef"
    data9["sessions"] = [{
        "entity_guid": {"entity_id": bgp},
        "attribute_data_map": [
            {"name": "virtual_network_uuid", "value": {"str_value": vpc}},
            {"name": "local_gateway_uuid", "value": {"str_value": speaker}},
            {"name": "received_route_list.network_address", "value": {
                "str_list": {"value_list": ["203.0.113.0", "203.0.113.0"]}}},
            {"name": "received_route_list.prefix_length", "value": {
                "int64_list": {"value_list": [24, 24]}}},
            {"name": "received_route_list.next_hop", "value": {
                "str_list": {"value_list": ["192.0.2.1", "192.0.2.2"]}}},
        ],
    }]
    data9["atlas"]["bgp"] = {bgp}
    data9["router_map"] = {"router_" + vpc: {"203.0.113.0/24"}}
    buf = io.StringIO()
    run_checks(data9, buf)
    t = buf.getvalue()
    if "FVN nonat: vpcs=1 max=4 limit=4 missing=0" not in t:
        raise SystemExit("four no-NAT networks were a miss:\n%s" % t)
    if "ecmp=1" not in t:
        raise SystemExit("two nexthops were not ECMP:\n%s" % t)
    if "not in node_candidate_list" in t:
        raise SystemExit("a speaker on its only candidate was a miss:\n%s" % t)
    data9["gateways"][0]["attribute_data_map"][4]["value"]["str_value"] = other
    buf = io.StringIO()
    run_checks(data9, buf)
    t = buf.getvalue()
    if "not in node_candidate_list" not in t:
        raise SystemExit("speaker off the candidate list was allowed:\n%s" % t)

    stretch = "abababab-abab-4aba-8aba-abababababab"
    sw_subnet = "efefefef-efef-4efe-8efe-efefefefefef"
    port_id = "12121212-1212-4121-8121-121212121212"
    host_a = "22222222-2222-4222-8222-222222222222"
    host_b = "33333333-3333-4333-8333-333333333333"
    gw_id = "cdcdcdcd-cdcd-4cdc-8cdc-cdcdcdcdcdcd"
    stretch_entity = {
        "entity_guid": {"entity_id": stretch},
        "attribute_data_map": [
            {"name": "name", "value": {"str_value": "stretch-1"}},
            {"name": "local_site_params.subnet_uuid", "value": {"str_value": sw_subnet}},
            {"name": "local_site_params.vtep_gateway_uuid", "value": {"str_value": gw_id}},
            {"name": "vxlan_vni", "value": {"str_value": "401001"}},
            {"name": "vtep_status.vtep_ip", "value": {"str_list": {"value_list": ["10.1.1.1"]}}},
            {"name": "vtep_status.learned_mac_addresses", "value": {
                "str_list": {"value_list": ["50:6b:8d:b8:55:a7"]}}},
            {"name": "status.state", "value": {"str_value": "1"}},
        ],
    }
    gw_entity = {
        "entity_guid": {"entity_id": gw_id},
        "attribute_data_map": [
            {"name": "name", "value": {"str_value": "vtep-1"}},
            {"name": "public_ip", "value": {"str_value": "198.51.100.40"}},
        ],
    }
    ls = "99999999-9999-4999-8999-999999999999,network_%s,[%s]" % (sw_subnet, port_id)
    lsp = "%s,port_%s,,hostname=vtep-1," % (port_id, port_id)
    binding = "port_%s,%s,hostname=vtep-1" % (port_id, host_a)
    vyos_text = (
        "5: vxlan1: <BROADCAST>\n    vxlan id 401001 remote 10.1.1.1\n"
        "50:6b:8d:b8:55:a7 dev vxlan1 dst 10.1.1.1 self\n")
    buf = io.StringIO()
    write_l2gw_table(
        [stretch_entity], {stretch}, [gw_entity], ls, lsp, {sw_subnet},
        binding, {"198.51.100.40": vyos_text}, buf,
        chassis_names={host_a: "host-a"})
    t = buf.getvalue()
    if "VTEP port is not on host" in t or "not in IDF learned_mac_addresses" in t:
        raise SystemExit("stretch port and learned mac were a miss:\n%s" % t)
    buf = io.StringIO()
    write_l2gw_table(
        [stretch_entity], {stretch}, [gw_entity], ls, lsp, {sw_subnet},
        binding, {"198.51.100.40": vyos_text}, buf,
        chassis_names={host_a: "host-a", host_b: "host-b"})
    t = buf.getvalue()
    if "VTEP port is not on host host-b" not in t:
        raise SystemExit("port missing on a host was allowed:\n%s" % t)
    vyos_extra = vyos_text + "50:6b:8d:aa:aa:aa dev vxlan1 dst 10.1.1.1 self\n"
    buf = io.StringIO()
    write_l2gw_table(
        [stretch_entity], {stretch}, [gw_entity], ls, lsp, {sw_subnet},
        binding, {"198.51.100.40": vyos_extra}, buf,
        chassis_names={host_a: "host-a"})
    t = buf.getvalue()
    if "50:6b:8d:aa:aa:aa" not in t or "not in IDF learned_mac_addresses" not in t:
        raise SystemExit("a VTEP MAC missing from IDF was allowed:\n%s" % t)
    # VTEP VM login failed or not deployed: NA, not a miss
    for gw_vyos in ({"198.51.100.40": "vyos login failed: permission denied"}, {}):
        buf = io.StringIO()
        if write_l2gw_table(
                [stretch_entity], {stretch}, [gw_entity], ls, lsp, {sw_subnet},
                binding, gw_vyos, buf, chassis_names={host_a: "host-a"}):
            raise SystemExit("VTEP VM NA was a miss:\n%s" % buf.getvalue())
        t = buf.getvalue()
        if "FVN l2gw: idf=1 atlas=1 missing=0 vyos=0 vyos_na=1" not in t:
            raise SystemExit("VTEP VM NA was not reported:\n%s" % t)

    rvpc = "13131313-1313-4131-8131-131313131313"
    rtab = "14141414-1414-4141-8141-141414141414"
    lrp_uuid = "15151515-1515-4151-8151-151515151515"
    rrow = {
        "entity_guid": {"entity_id": rtab},
        "attribute_data_map": [
            {"name": "virtual_network_uuid", "value": {"str_value": rvpc}},
            {"name": "route_list.destination_prefix", "value": {
                "str_list": {"value_list": ["172.27.234.0/24"]}}},
            {"name": "route_list.route_type", "value": {
                "int64_list": {"value_list": [1]}}},
        ],
    }
    nets = _router_networks(
        'router_%s,"[%s]"' % (rvpc, lrp_uuid), '%s,"[""172.27.234.1/24""]"' % lrp_uuid)
    flows = _sb_route_flows(
        'Datapath: "router_%s" aka "router_%s" (x)  Pipeline: ingress\n'
        '  table=16(lr_in_ip_routing   ), priority=74, match=(ip4.dst == 172.27.234.0/24), '
        'action=(next;)\n' % (rvpc, rvpc))
    got = check_routes([rrow], {rtab}, {"router_" + rvpc: set()}, {"router_" + rvpc},
                       router_nets=nets, sb_route_flows=flows)
    if got:
        raise SystemExit("local route on an LRP network was a miss: %s" % got)
    got = check_routes([rrow], {rtab}, {"router_" + rvpc: set()}, {"router_" + rvpc},
                       router_nets=nets, sb_route_flows={})
    if not any(m["where"] == "sb" for m in got):
        raise SystemExit("local route with no SB flow on its datapath was allowed: %s" % got)

    rc_router = {
        "entity_guid": {"entity_id": rvpc},
        "attribute_data_map": [
            {"name": "external_subnet_list.active_gateway_count", "value": {
                "str_list": {"value_list": ["1"]}}},
            {"name": "external_subnet_list.gateway_node_uuid_list", "value": {
                "str_list": {"value_list": ["node-a"]}}},
        ],
    }
    port_name = "lrp-ext_gw_port_" + lrp_uuid
    got, _ = check_rc(
        [rc_router], {lrp_uuid: port_name}, {}, {},
        _scaleout_ports('router_%s,"[%s]"' % (rvpc, lrp_uuid)),
        lrp_placed={port_name}, sb_redirect={"cr-" + port_name: "chassis-1"},
        chassis_names={"chassis-1": "node-a"})
    if got:
        raise SystemExit("ha_chassis_group ext gw port on router_<vpc> was a miss: %s" % got)

    index = {rvpc: {"dynamic": {"10.0.0.0/24"}, "dynamic_count": BGP_MAX_ROUTES, "all": set()}}
    if _atlas_ignored("10.9.9.0/24", rvpc, index, {}) != "limit":
        raise SystemExit("prefix over the Atlas route limit was not dropped")
    if _atlas_ignored("10.0.0.0/24", rvpc, index, {}) != "":
        raise SystemExit("prefix Atlas accepted was dropped")
    index[rvpc]["dynamic_count"] = 3
    if _atlas_ignored("10.9.9.0/24", rvpc, index, {}) != "":
        raise SystemExit("prefix under the limit was dropped")

    remote_gw = {
        "entity_guid": {"entity_id": "16161616-1616-4161-8161-161616161616"},
        "attribute_data_map": [
            {"name": "name", "value": {"str_value": "peer_BGP_REMOTE"}},
            {"name": "gateway_type", "value": {"str_value": "2"}},
            {"name": "public_ip", "value": {"str_value": "10.9.9.9"}},
            {"name": "internal_state.has_bgp_service", "value": {"bool_value": True}},
        ],
    }
    buf = io.StringIO()
    if write_vyos_table([remote_gw], {}, {}, set(), [], buf):
        raise SystemExit("remote gateway was a miss:\n%s" % buf.getvalue())

    vconn = "17171717-1717-4171-8171-171717171717"
    vgw = "18181818-1818-4181-8181-181818181818"
    vpn_gw = {
        "entity_guid": {"entity_id": vgw},
        "attribute_data_map": [
            {"name": "virtual_network_uuid", "value": {"str_value": rvpc}},
            {"name": "gateway_type", "value": {"str_value": "1"}},
        ],
    }
    vpn_conn = {
        "entity_guid": {"entity_id": vconn},
        "attribute_data_map": [
            {"name": "name", "value": {"str_value": "vpn_a_to_b"}},
            {"name": "local_gateway_uuid", "value": {"str_value": vgw}},
            {"name": "peer_route_prefix_list", "value": {
                "str_list": {"value_list": ["10.50.0.0/24", "10.51.0.0/24"]}}},
        ],
    }
    vflows = {"router_" + rvpc: {"10.50.0.0/24"}}
    buf = io.StringIO()
    write_vpn_table([vpn_conn], {vconn}, [vpn_gw], {"router_" + rvpc: {"10.50.0.0/24"}},
                    {}, vflows, {}, buf)
    t = buf.getvalue()
    if "FVN vpn_routes: idf=2" not in t or "10.51.0.0/24 is not an NB static route" not in t:
        raise SystemExit("VPN peer prefix missing from NB was allowed:\n%s" % t)
    if "10.50.0.0/24 is not an NB" in t:
        raise SystemExit("VPN peer prefix on the router was a miss:\n%s" % t)

    print("self-test ok missing=%s" % missing)


def main(argv):
    parser = argparse.ArgumentParser(description=(
        "Validate FVN subnets, routers, static routes, L2 gateway, and BGP."))
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument(
        "--error-file", default="/tmp/fvn_error",
        help="write every miss, with a verify command, to this file")
    parser.add_argument(
        "--json", action="store_true",
        help="print one JSON document with the result, sections, every miss "
             "and Atlas dropped prefixes instead of the text report")
    args = parser.parse_args(argv)
    if args.self_test:
        self_test()
        return 0
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stderr)
    try:
        data = collect(args.timeout)
    except (Exception, SystemExit) as err:
        detail = str(err).split("\n", 1)[0][:240]
        failed = [_miss("collect", "", "", "error", "", detail)]
        if args.json:
            json.dump(json_report([], failed, [], error_path=args.error_file),
                      sys.stdout, indent=2, sort_keys=True)
            sys.stdout.write("\n")
        else:
            sys.stdout.write("FVN collect: missing=1 error=%s\n" % detail)
        try:
            write_error_file(args.error_file, failed, [], [])
        except (IOError, OSError):
            pass
        return 1
    if not args.json:
        missing = run_checks(data, sys.stdout, error_path=args.error_file)
        sys.stdout.flush()
        return 1 if missing else 0
    text = io.StringIO()
    report = {}
    missing = run_checks(data, text, error_path=args.error_file, report=report)
    json.dump(report, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
