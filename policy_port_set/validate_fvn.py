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
                             Logical_Switch and a localnet or l2gateway port,
                             the SB datapath for that switch, and a vxlan
                             interface with that VNI on the local gateway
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


def check_routes(rows, atlas_tables, routers, sb_names):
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
        for prefix, kind in _active_prefixes(attrs):
            if prefix not in owned:
                misses.append(_miss(
                    "route", uid, vpc, "nb", prefix,
                    "prefix %s route_type=%s is not on router %s" % (
                        prefix, kind or "?", router_name or vpc)))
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
    """VPC uuid -> port uuids on gw-scale-out-router_nat_<vpc>_*."""
    found = {}
    for line in (text or "").splitlines():
        if "," not in line:
            continue
        name, rest = line.split(",", 1)
        if not name.startswith("gw-scale-out-router_nat_"):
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


def check_rc(routers, lrp_names, rc_by_name, sb_by_port, scaleout):
    """Selected redirect chassis must match NB hosting, SB placement, and IDF."""
    misses = []
    checked = 0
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
            if not pair:
                misses.append(_miss(
                    "rc", vpc, name, "nb", "redirect-chassis",
                    "ext gw %s has no redirect-chassis" % lrp_name))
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
                "selected redirect-chassis count=%s" % len(selected)))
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


_MISS_COLUMNS = ["kind", "uuid", "name", "where", "expected", "detail"]


def _write_misses(handle, rows):
    if rows:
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
            lambda: _uuids_from(atlas_rows("layer2_stretch.list", timeout), "uuid"), set()),
        "bgp": grab(
            "atlas_bgp",
            lambda: _uuids_from(atlas_rows("bgp_session.list", timeout), "uuid"), set()),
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
    scaleout = _scaleout_ports(grab(
        "nb_router_ports",
        lambda: ovn_csv("nb", "name,ports", "Logical_Router", timeout), ""))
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
    vyos = {}
    seen = set()
    for entity in gateways or []:
        ip = _gateway_ip(_gateway_view(entity))
        if not ip or ip in seen:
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


def write_bgp_table(sessions, atlas, router_map, learned_prefixes, handle,
                    failed=None, gateways=None):
    """BGP. Each received prefix must be a static route or a Southbound Learned_Route.

    IC routes and Northbound ic-learned routes are not Learned_Route rows.
    Several nexthops for one prefix are ECMP. The active speaker must be a
    candidate node. No hot-standby node is required.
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
    sb_learned = set()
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
        if uid not in (atlas or set()):
            attrs = _attrs(entity)
            vpc = str(attrs.get("virtual_network_uuid") or "").strip().lower()
            miss_rows.append(_miss(
                "bgp", uid, vpc, "atlas", uid,
                "atlas bgp_session.list has no %s" % uid))
            continue
        attrs = _attrs(entity)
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
        static = set()
        for name, prefixes in (router_map or {}).items():
            if vpc and vpc in str(name).lower():
                static.update(prefixes or set())
        for prefix in received:
            prefix = str(prefix).strip()
            if not prefix:
                continue
            if prefix in static or prefix in sb_learned:
                continue
            miss_rows.append(_miss(
                "bgp", uid, vpc, "nb", prefix,
                "received prefix %s is not a static route or learned route" % prefix))
    handle.write("FVN bgp: idf=%s atlas=%s ecmp=%s missing=%s\n" % (
        count, atlas_count, ecmp, len(miss_rows)))
    handle.write(
        "bgp note: several nexthops for one prefix are ECMP. The active "
        "speaker must be a candidate node. Hot-standby is not required.\n")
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
        "state": _text(attrs, "status.state"),
        "tunnel": _text(attrs, "status.tunnel_state"),
        "iface_state": _text(attrs, "status.interface_state"),
        "detail": _text(attrs, "status.detail"),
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
                     handle, failed=None, errors=None):
    """Log into every local VPN, VTEP, and BGP gateway VM.

    A remote gateway with no address is not a VM. A login failure is a miss.
    After login, the VPC must be a Northbound router and a Southbound datapath.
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
        handle.write("FVN vyos: gateways=0 missing=0\n")
        handle.write(
            "vyos note: no VPN, VTEP, or BGP gateway VMs on this PC.\n")
        return 0
    learned = set(str(item).strip() for item in (learned_prefixes or []) if str(item).strip())
    miss_rows = []
    shown = []
    for row in rows:
        ip = _gateway_ip(row)
        kinds = ",".join(row["kinds"]) or "gateway"
        if not ip:
            shown.append({
                "kind": kinds, "name": row["name"], "uuid": row["uuid"],
                "vpc": row["vpc"], "ip": "", "login": "skip",
                "interfaces": "", "routes": "", "nb": "", "sb": "",
            })
            continue
        text = (vyos or {}).get(ip) or ""
        if errors.get("vyos_" + ip):
            text = "vyos login failed: " + errors["vyos_" + ip]
        login_ok = bool(text) and not text.startswith("vyos login failed")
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
            "login": "yes" if login_ok else "no",
            "interfaces": interfaces,
            "routes": " ".join(prefixes),
            "nb": "yes" if nb_ok else "no",
            "sb": "yes" if sb_ok else "no",
        })
        if not login_ok:
            miss_rows.append(_miss(
                "vyos", row["uuid"], row["name"], "vyos", ip,
                text or ("vyos login failed: %s" % ip)))
            continue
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
            for prefix in prefixes:
                if prefix in static or prefix in learned:
                    continue
                miss_rows.append(_miss(
                    "vyos", row["uuid"], row["name"], "nb", prefix,
                    "vyos route %s is not on the VPC router or Learned_Route" % prefix))
    handle.write("FVN vyos: gateways=%s missing=%s\n" % (len(rows), len(miss_rows)))
    handle.write(
        "vyos note: every local VPN, VTEP, and BGP VM is logged into. "
        "A remote gateway with no address is skipped. VPN must show ipsec, "
        "vti, or gre. BGP must be running. A VM route other than 100.64 and "
        "169.254 must be a VPC static route or a Southbound Learned_Route.\n")
    _table(handle, [
        "kind", "name", "uuid", "vpc", "ip", "login",
        "interfaces", "routes", "nb", "sb"], shown)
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


def vyos_dump(ip, timeout):
    """Interfaces and routes. Password login first, then the PC client key."""
    remote = (
        "ip -br link; echo ---IF---; ip -d link show type vxlan; "
        "echo ---RT---; ip route; echo ---SEC---; "
        "sudo ipsec status 2>/dev/null | head -n 40; echo ---BGP---; "
        "vtysh -c 'show ip bgp summary' 2>/dev/null | head -n 40")
    opts = [
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "StrictHostKeyChecking=no",
        "-o", "ConnectTimeout=15",
    ]
    rc, out, err = _run(
        ["sshpass", "-p", "vyos", "ssh",
         "-o", "PreferredAuthentications=password",
         "-o", "PubkeyAuthentication=no"] + opts + ["vyos@" + ip, remote],
        min(int(timeout), 40))
    if rc == 0:
        return out or ""
    rc2, out2, err2 = _run(
        ["ssh", "-o", "BatchMode=yes"] + opts + ["vyos@" + ip, remote],
        min(int(timeout), 40))
    if rc2 == 0:
        return out2 or ""
    detail = (err2 or err or out2 or out or "login failed").split("\n", 1)[0][:200]
    return "vyos login failed: " + detail


def _csv_table(text):
    return list(csv.reader(io.StringIO(text or "")))


def _ls_ports(text):
    """Logical switch name to the port uuids on that switch."""
    found = []
    for cols in _csv_table(text):
        if len(cols) < 3:
            continue
        ports = set()
        for token in cols[2].replace(",", " ").split():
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
                     binding_text, vyos, handle, failed=None, errors=None):
    """Each layer2_stretch against Atlas, the gateway VXLAN, NB, and SB.

    No stretches is a pass. The gateway is not contacted in that case.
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
    miss_rows = []
    shown = []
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
        nb_ok, nb_detail = _stretch_nb(row, switches, ports, errors)
        sb_ok, sb_detail = _stretch_sb(row, sb_names, binding, ports, switches, errors)
        vyos_ok, vyos_detail = _stretch_vyos(row, ip, vyos_text)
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
            "vyos": "yes" if vyos_ok else "no",
            "nb": "yes" if nb_ok else "no",
            "sb": "yes" if sb_ok else "no",
        })
        if uid not in (atlas or set()):
            detail = errors.get("atlas_l2") or (
                "atlas layer2_stretch.list has no %s" % uid)
            miss_rows.append(_miss("l2gw", uid, name, "atlas", uid, detail))
        if not row["state"]:
            miss_rows.append(_miss(
                "l2gw", uid, name, "idf", "status.state",
                "stretch status.state is empty"))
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
    handle.write("FVN l2gw: idf=%s atlas=%s missing=%s\n" % (
        count, len(atlas or set()), len(miss_rows)))
    handle.write(
        "l2gw note: IDF is the stretch. VyOS must show vxlan id <vni> and each "
        "vtep_status.vtep_ip. NB must have the local subnet switch and a "
        "localnet or l2gateway port, or the vni on a port of that switch. "
        "SB must have that switch datapath and the port binding.\n")
    _table(handle, [
        "name", "uuid", "subnet", "vni", "local_gw", "gateway_ip",
        "remote_vtep", "state", "tunnel", "vyos", "nb", "sb"], shown)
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


def run_checks(data, handle):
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
                data["routes"], atlas["route"], data["router_map"], data["sb_names"]),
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
            data["sb_gateway"], data["scaleout"])
        transit_misses, transit_checked = check_transit(
            data["rc_by_name"], data["sb_redirect"], data["chassis_names"])
        misses.extend(transit_misses)
        if errors.get("sb_bind"):
            misses = [m for m in misses if "l3gateway-chassis" not in m.get("detail", "")]
            misses.append(_miss("rc", "", "", "sb", "", errors["sb_bind"]))
        if errors.get("sb_chassis"):
            misses = [m for m in misses if "cr-lrp chassis" not in m.get("detail", "")]
            misses.append(_miss("rc", "", "", "sb", "", errors["sb_chassis"]))
        return write_report(
            "rc", checked + transit_checked, checked + transit_checked, misses, handle, failed)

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

    total += _safe(handle, "subnet", subnet, failed)
    total += _safe(handle, "router", router, failed)
    total += _safe(handle, "route", route, failed)
    total += _safe(handle, "l2gw", lambda: write_l2gw_table(
        data.get("stretches") or [], atlas.get("l2gw") or set(),
        data.get("gateways") or [], data.get("ls_ports") or "",
        data.get("lsp_text") or "", data.get("sb_names") or set(),
        data.get("binding_text") or "", data.get("vyos") or {},
        handle, failed, data.get("errors")), failed)
    total += _safe(handle, "bgp", lambda: write_bgp_table(
        data.get("sessions") or [], atlas.get("bgp") or set(),
        data.get("router_map") or {},
        data.get("sb_learned_prefixes") or [],
        handle, failed, data.get("gateways") or []), failed)
    total += _safe(handle, "vyos", lambda: write_vyos_table(
        data.get("gateways") or [], data.get("vyos") or {},
        data.get("router_map") or {}, data.get("sb_names") or set(),
        data.get("sb_learned_prefixes") or [],
        handle, failed, data.get("errors")), failed)
    total += _safe(handle, "nonat", lambda: write_nonat_table(
        data.get("routers") or [], data.get("subnets") or [],
        handle, failed), failed)
    total += _safe(handle, "lb", lambda: write_lb_table(
        data.get("lb_sessions") or [], atlas.get("lb") or set(),
        data.get("nb_extra") or "", data.get("lb_text") or "",
        data.get("router_lb_text") or "", handle, failed), failed)
    total += _safe(handle, "pbr", lambda: write_pbr_table(
        data.get("pbr_policies") or [], atlas.get("pbr") or set(),
        data.get("nb_extra") or "", data.get("router_map") or {},
        data.get("router_policy_text") or "", data.get("policy_detail_text") or "",
        handle, failed), failed)
    total += _safe(handle, "rc", rc, failed)
    total += _safe(handle, "cfg", cfg, failed)
    total += _safe(handle, "learned", learned, failed)
    total += _safe(handle, "tap", tap, failed)
    handle.write("FVN failed: count=%s\n" % len(failed))
    _write_misses(handle, failed)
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
    isolated, iso_subnet, _vpc, _node, _learned, _chassis = _sample()
    isolated["errors"] = {
        "nb_switch": "ovn-nbctl Logical_Switch failed",
        "tap": "AHV Gateway cert missing",
    }
    isolated["switches"] = set()
    buf = io.StringIO()
    if run_checks(isolated, buf) < 2:
        raise SystemExit("a failed fetch should count for that check only:\n%s" % buf.getvalue())
    isolated_text = buf.getvalue()
    if iso_subnet in isolated_text:
        raise SystemExit("switch fetch failure became a per-subnet miss:\n%s" % isolated_text)
    if "Logical_Switch failed" not in isolated_text or "AHV Gateway cert missing" not in isolated_text:
        raise SystemExit("failed checks were not reported:\n%s" % isolated_text)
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
    missing = run_checks(data, buf)
    text = buf.getvalue()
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
    if "FVN bgp: idf=1 atlas=1 ecmp=0 missing=0" not in t:
        raise SystemExit("Southbound Learned_Route prefix was a miss:\n%s" % t)

    # every local gateway VM is logged into; a failed login is a miss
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
    run_checks(data8, buf)
    t = buf.getvalue()
    if "198.51.100.10" not in t or "198.51.100.11" not in t:
        raise SystemExit("not every gateway VM was listed:\n%s" % t)
    if "vyos login failed" not in t:
        raise SystemExit("VPN login failure was not a miss:\n%s" % t)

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

    print("self-test ok missing=%s" % missing)


def main(argv):
    parser = argparse.ArgumentParser(description=(
        "Validate FVN subnets, routers, static routes, L2 gateway, and BGP."))
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--self-test", action="store_true")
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
        sys.stdout.write(
            "FVN collect: missing=1 error=%s\n" % str(err).split("\n", 1)[0][:240])
        return 1
    missing = run_checks(data, sys.stdout)
    sys.stdout.flush()
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
