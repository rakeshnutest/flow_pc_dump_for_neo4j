#!/usr/bin/env python3
"""Resolve VM, VPC, subnet, and MAC for one or more IP addresses.

Runs on a Prism Central VM with the system python3. Uses idfcli only and
writes nothing to disk.

  virtual_nic       IP -> NIC, MAC, VM, subnet
  vm                VM name, power state, host, cluster
  virtual_network   subnet name/type and VPC uuid
  atlas_virtual_network
                    VPC name/type (falls back to vpc/virtual_private_cloud)

One IP may match more than one NIC, and every match is printed. VLAN
subnets use the ALL_VLAN VPC uuid (...0001); the displayed VPC is
basic_vlan or advanced_vlan from the subnet's advanced-networking flag.
If the Atlas VPC entity is unavailable, the VPC name falls back to the
subnet name.

  python3 ip_vm_lookup.py 192.168.2.26
  python3 ip_vm_lookup.py 192.168.2.26 192.168.2.88
  python3 ip_vm_lookup.py --ip 192.168.2.26 --ip 192.168.2.88
  python3 ip_vm_lookup.py --ip-file ips.txt --json
  python3 ip_vm_lookup.py 192.168.2.26 -o json
  python3 ip_vm_lookup.py --verbose 192.168.2.26
  python3 ip_vm_lookup.py --no-header 192.168.2.26
  python3 ip_vm_lookup.py --self-test

Exit status: 0 when every requested IP matched, 1 when any IP had no
match, 2 for invalid input or an IDF collection failure.
"""
from __future__ import print_function

import argparse
import csv
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import uuid

IDF_BINS = (
    "/home/docker/msp_controller/bootstrap/msp_tools/cmsp-scripts/idfcli",
    "/home/nutanix/bin/idfcli",
    "/usr/local/nutanix/bin/idfcli",
)
UUID_ZERO = "00000000-0000-0000-0000-000000000000"
ALL_VLAN_VPC_UUID = "00000000-0000-0000-0000-000000000001"
ALL_VLAN_VPC_NAME = "VLAN"
BASIC_VLAN_VPC_NAME = "basic_vlan"
ADVANCED_VLAN_VPC_NAME = "advanced_vlan"
VM_TYPES = ("vm", "mh_vm", "ahv_vm")
NIC_TYPES = ("virtual_nic",)
SUBNET_TYPES = ("virtual_network", "subnet")
VPC_TYPES = ("atlas_virtual_network", "vpc", "virtual_private_cloud")
IP_ATTRS = (
    "ipv4_addresses", "assigned_ipv4_addresses",
    "ipv6_addresses", "assigned_ipv6_addresses",
    "ip_addresses",
)
COLUMNS = (
    "ip", "vm", "nic_uuid", "mac", "subnet", "vpc",
)
VERBOSE_COLUMNS = (
    "ip", "vm", "vm_uuid", "nic_uuid", "mac",
    "subnet", "subnet_uuid", "subnet_type",
    "vpc", "vpc_uuid", "vpc_type",
)


def log(message):
  sys.stderr.write(str(message) + "\n")


def first_attr(row, *names, **kwargs):
  default = kwargs.get("default")
  for name in names:
    value = row.get(name)
    if value not in (None, "", []):
      return value
  return default


def as_list(value):
  if value is None or value == "":
    return []
  if isinstance(value, list):
    return value
  return [value]


def as_uuid(value):
  if isinstance(value, dict):
    value = value.get("ext_id") or value.get("uuid") or value.get("id")
  if value is None or value == "" or value == b"":
    return ""
  if hasattr(value, "hex"):
    hex_str = str(value.hex).replace("-", "").lower()
    if len(hex_str) == 32 and all(c in "0123456789abcdef" for c in hex_str):
      return str(uuid.UUID(hex_str))
  if isinstance(value, (bytes, bytearray)):
    raw = bytes(value)
    if len(raw) == 16:
      return str(uuid.UUID(bytes=raw))
    try:
      value = raw.decode("utf-8")
    except Exception:
      return ""
  text = str(value).strip()
  if "::" in text:
    text = text.split("::", 1)[0]
  compact = text.replace("-", "").lower()
  if len(compact) == 32 and all(c in "0123456789abcdef" for c in compact):
    return str(uuid.UUID(compact))
  return ""


def canonical_ip(value):
  """Return a canonical IP, or "" when value is not an IP/CIDR."""
  text = str(value or "").strip()
  if not text:
    return ""
  if text.startswith("["):
    end = text.find("]")
    if end > 0:
      text = text[1:end]
  if "/" in text:
    text = text.split("/", 1)[0]
  if "%" in text and ":" in text:
    text = text.split("%", 1)[0]
  try:
    return ipaddress.ip_address(text).compressed.lower()
  except ValueError:
    return ""


def ip_values(row):
  """All IP-looking values for a NIC or VM, preserving source order."""
  out, seen = [], set()
  for name in IP_ATTRS:
    for item in as_list(row.get(name)):
      text = str(item or "").strip()
      key = canonical_ip(text)
      if not key or key in seen:
        continue
      seen.add(key)
      out.append(text)
  return out


def idf_json_value(value):
  if value is None:
    return None
  if isinstance(value, list):
    return [idf_json_value(item) for item in value]
  if not isinstance(value, dict):
    return value
  if "str_list" in value:
    inner = value.get("str_list")
    items = list(inner.get("value_list") or []) if isinstance(
        inner, dict) else (inner if isinstance(inner, list) else [])
    return [idf_json_value(item) for item in items]
  if "value_list" in value and set(value.keys()) <= set(
      ("value_list", "timestamp_usecs")):
    return [idf_json_value(item) for item in (value.get("value_list") or [])]
  if "str_value" in value:
    return str(value.get("str_value") or "")
  if "bool_value" in value:
    return bool(value.get("bool_value"))
  for key in ("int64_value", "uint64_value", "int32_value"):
    if key in value:
      try:
        return int(value.get(key))
      except (TypeError, ValueError):
        return value.get(key)
  if "bytes_value" in value or "bytes_list" in value:
    return None
  return value


def flatten_entity(ent):
  if not isinstance(ent, dict):
    return None
  attrs = {}
  guid = ent.get("entity_guid") or {}
  if isinstance(guid, dict):
    uid = as_uuid(guid.get("entity_id") or "")
    if uid:
      attrs["ext_id"] = uid
  adm = ent.get("attribute_data_map")
  if isinstance(adm, list):
    items = adm
  elif isinstance(adm, dict):
    if adm.get("name"):
      items = [adm]
    else:
      items = [{"name": key, "value": val} for key, val in adm.items()]
  else:
    items = []
  if not items:
    row = dict(ent)
    row.pop("attribute_data_map", None)
    row.pop("__zprotobuf__", None)
    if attrs.get("ext_id"):
      row.setdefault("ext_id", attrs["ext_id"])
    return row
  for item in items:
    if not isinstance(item, dict):
      continue
    name = item.get("name") or ""
    if not name or name == "__zprotobuf__":
      continue
    if "value" in item:
      attrs[name] = idf_json_value(item.get("value"))
    else:
      attrs[name] = idf_json_value(
          {key: val for key, val in item.items() if key != "name"})
  return attrs or None


def loaded_rows(parsed):
  if isinstance(parsed, list):
    ents = parsed
  elif isinstance(parsed, dict):
    raw = parsed.get("entity")
    if raw is None:
      raw = parsed.get("entities")
    if raw is None:
      raw = parsed.get("data")
    if isinstance(raw, list):
      ents = raw
    elif isinstance(raw, dict) and raw:
      ents = [raw]
    elif parsed.get("attribute_data_map") or parsed.get("entity_guid"):
      ents = [parsed]
    else:
      ents = []
  else:
    ents = []
  rows = []
  for ent in ents:
    if not isinstance(ent, dict):
      continue
    if ent.get("attribute_data_map") or ent.get("entity_guid"):
      flat = flatten_entity(ent)
      if flat:
        rows.append(flat)
      continue
    row = dict(ent)
    row.pop("__zprotobuf__", None)
    rows.append(row)
  return rows


def parse_idf_stdout(raw):
  text = raw.decode("utf-8", "replace") if isinstance(
      raw, (bytes, bytearray)) else str(raw or "")
  stripped = text.strip()
  if not stripped:
    return [], ""
  if stripped.lower().startswith("notfound"):
    return [], ""
  try:
    return loaded_rows(json.loads(stripped)), ""
  except ValueError as first_error:
    start = stripped.find("{")
    if start >= 0:
      try:
        return loaded_rows(json.loads(stripped[start:])), ""
      except ValueError:
        pass
    return [], "invalid json: %s" % first_error


def idfcli_bin(explicit=""):
  if explicit:
    return explicit
  for path in IDF_BINS:
    if os.path.isfile(path) and os.access(path, os.X_OK):
      return path
  return shutil.which("idfcli") or "idfcli"


def _missing_type(stdout, stderr):
  text = stdout.decode("utf-8", "replace") if isinstance(
      stdout, (bytes, bytearray)) else str(stdout or "")
  if text.strip().lower().startswith("notfound"):
    return True
  err = stderr.decode("utf-8", "replace") if isinstance(
      stderr, (bytes, bytearray)) else str(stderr or "")
  return "is not found" in err


def fetch_type(entity_type, binary, timeout, file_dir=""):
  """Return (rows, error). A missing IDF type is an empty successful read."""
  if file_dir:
    path = os.path.join(file_dir, "%s.json" % entity_type)
    if not os.path.isfile(path):
      return [], ""
    try:
      with open(path, "rb") as handle:
        raw = handle.read()
    except Exception as exc:
      return [], "%s: %s" % (entity_type, exc)
    rows, err = parse_idf_stdout(raw)
    return rows, ("%s: %s" % (entity_type, err)) if err else ""

  commands = (
      [binary, "get", "entity", "-e", entity_type, "--all", "-o", "json"],
      [binary, "get", "entitytype", "-e", entity_type, "-o", "json"],
  )
  errors = []
  for argv in commands:
    try:
      proc = subprocess.Popen(
          argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
      stdout, stderr = proc.communicate(timeout=timeout)
    except Exception as exc:
      errors.append(str(exc))
      continue
    if _missing_type(stdout, stderr):
      return [], ""
    rows, parse_err = parse_idf_stdout(stdout)
    if rows:
      return rows, ""
    if proc.returncode == 0 and not parse_err:
      return [], ""
    if parse_err:
      errors.append(parse_err)
    else:
      err = stderr.decode("utf-8", "replace") if isinstance(
          stderr, (bytes, bytearray)) else str(stderr or "")
      errors.append("rc=%s %s" % (proc.returncode, err[:200]))
  return [], "%s: %s" % (entity_type, "; ".join(errors))


def fetch_first(types, binary, timeout, file_dir=""):
  """First non-empty entity type wins; aliases cover PC version differences."""
  errors = []
  for entity_type in types:
    rows, err = fetch_type(entity_type, binary, timeout, file_dir)
    if rows:
      return rows, ""
    if err:
      errors.append(err)
  return [], "; ".join(errors)


def map_vm(row):
  return {
      "uuid": as_uuid(first_attr(row, "ext_id", "vm_uuid", "uuid", "id")),
      "name": str(first_attr(row, "vm_name", "name", "display_name") or ""),
      "power_state": str(first_attr(row, "power_state") or ""),
      "host_uuid": as_uuid(first_attr(
          row, "node", "host_uuid", "node_uuid", "host")),
      "host": str(first_attr(row, "node_name", "host_name") or ""),
      "cluster_uuid": as_uuid(first_attr(row, "cluster", "cluster_uuid")),
      "cluster": str(first_attr(row, "cluster_name") or ""),
      "ips": ip_values(row),
      "mac": str(first_attr(row, "mac_address", "mac") or ""),
      "subnet_uuid": as_uuid(first_attr(
          row, "subnet_uuid", "virtual_network_uuid")),
  }


def map_nic(row):
  ips = ip_values(row)
  return {
      "uuid": as_uuid(first_attr(row, "ext_id", "uuid", "id", "nic_uuid")),
      "vm_uuid": as_uuid(first_attr(
          row, "vm", "vm_uuid", "virtual_machine_uuid",
          "hypervisor_specific_id")),
      "subnet_uuid": as_uuid(first_attr(
          row, "virtual_network", "subnet_uuid", "network_uuid",
          "virtual_network_uuid")),
      "mac": str(first_attr(row, "mac_address", "mac") or ""),
      "ips": ips,
      "ip_keys": set(filter(None, (canonical_ip(ip) for ip in ips))),
  }


def advanced_networking(row):
  value = first_attr(
      row, "is_advanced_networking", "advanced_networking",
      "advance_vlan", "is_advanced")
  if value in (None, ""):
    return None
  if isinstance(value, bool):
    return value
  return str(value).strip().lower() in ("true", "1", "yes")


def subnet_type_name(row, vpc_uuid):
  raw = str(first_attr(row, "subnet_type", "type") or "").strip()
  upper = raw.upper().lstrip("K")
  advanced_bool = advanced_networking(row)
  if advanced_bool is False:
    return "VLAN"
  if upper in ("VLAN", "OVERLAY"):
    return upper
  if vpc_uuid:
    return "OVERLAY"
  if first_attr(row, "vlan_id", "vlan") not in (None, "", 0, "0"):
    return "VLAN"
  return raw


def map_subnet(row):
  vpc_uuid = as_uuid(first_attr(
      row, "overlay_network_uuid", "vpc_uuid", "vpc_reference"))
  subnet_type = subnet_type_name(row, vpc_uuid)
  advanced = advanced_networking(row)
  vpc_name = ""
  vpc_type = ""
  if subnet_type.upper() == "VLAN":
    vpc_uuid = ALL_VLAN_VPC_UUID
    vpc_name = (ADVANCED_VLAN_VPC_NAME if advanced is True
                else BASIC_VLAN_VPC_NAME)
    vpc_type = vpc_name
  return {
      "uuid": as_uuid(first_attr(row, "ext_id", "uuid", "id")),
      "name": str(first_attr(row, "name", "subnet_name") or ""),
      "subnet_type": subnet_type,
      "vpc_uuid": vpc_uuid,
      "vpc_name": vpc_name,
      "vpc_type": vpc_type,
      "advanced_networking": advanced,
  }


def map_vpc(row):
  raw_type = first_attr(row, "vpc_type", "type", default="")
  return {
      "uuid": as_uuid(first_attr(row, "ext_id", "uuid", "id")),
      "name": str(first_attr(row, "name", "vpc_name") or ""),
      "vpc_type": str(raw_type if raw_type not in (None, "") else "REGULAR"),
  }


def vpc_name_from_subnet(name):
  text = str(name or "").strip()
  lower = text.lower()
  for token in ("_subnet_", "-subnet-"):
    idx = lower.rfind(token)
    if idx > 0:
      return text[:idx]
  return ""


def fallback_vpc_name(vpc_uuid, subnet_name=""):
  if vpc_uuid == ALL_VLAN_VPC_UUID:
    return ALL_VLAN_VPC_NAME
  inferred = vpc_name_from_subnet(subnet_name)
  if inferred:
    return inferred
  return ("VPC_%s" % vpc_uuid[:8]) if vpc_uuid else ""


def unique_by_uuid(rows):
  out, seen = [], set()
  for row in rows:
    uid = row.get("uuid") or ""
    if uid and uid in seen:
      continue
    if uid:
      seen.add(uid)
    out.append(row)
  return out


def build_indexes(vm_rows, nic_rows, subnet_rows, vpc_rows):
  vms = {rec["uuid"]: rec for rec in vm_rows if rec.get("uuid")}
  subnets = {rec["uuid"]: rec for rec in subnet_rows if rec.get("uuid")}
  vpcs = {rec["uuid"]: rec for rec in vpc_rows if rec.get("uuid")}
  vpcs.setdefault(ALL_VLAN_VPC_UUID, {
      "uuid": ALL_VLAN_VPC_UUID,
      "name": ALL_VLAN_VPC_NAME,
      "vpc_type": "VLAN",
  })
  # Fill VPCs that IDF does not expose as atlas_virtual_network/vpc.
  for subnet in subnet_rows:
    vpc_uuid = subnet.get("vpc_uuid") or ""
    if not vpc_uuid:
      continue
    if vpc_uuid not in vpcs:
      vpcs[vpc_uuid] = {
          "uuid": vpc_uuid,
          "name": fallback_vpc_name(vpc_uuid, subnet.get("name") or ""),
          "vpc_type": "VLAN" if vpc_uuid == ALL_VLAN_VPC_UUID else "REGULAR",
      }
    elif not vpcs[vpc_uuid].get("name"):
      vpcs[vpc_uuid]["name"] = fallback_vpc_name(
          vpc_uuid, subnet.get("name") or "")
  return vms, unique_by_uuid(nic_rows), subnets, vpcs


def lookup(queries, vm_rows, nic_rows, subnet_rows, vpc_rows):
  vms, nics, subnets, vpcs = build_indexes(
      vm_rows, nic_rows, subnet_rows, vpc_rows)
  results = []
  for query in queries:
    matches = []
    for nic in nics:
      if query not in nic.get("ip_keys", set()):
        continue
      vm = vms.get(nic.get("vm_uuid") or "") or {}
      subnet = subnets.get(nic.get("subnet_uuid") or "") or {}
      vpc_uuid = subnet.get("vpc_uuid") or ""
      vpc = vpcs.get(vpc_uuid) or {}
      vpc_name = subnet.get("vpc_name") or vpc.get("name") or ""
      vpc_type = subnet.get("vpc_type") or vpc.get("vpc_type") or ""
      matches.append({
          "ip": query,
          "vm": vm.get("name") or "",
          "vm_uuid": vm.get("uuid") or nic.get("vm_uuid") or "",
          "vm_power_state": vm.get("power_state") or "",
          "nic_uuid": nic.get("uuid") or "",
          "mac": nic.get("mac") or "",
          "nic_ips": nic.get("ips") or [],
          "subnet": subnet.get("name") or "",
          "subnet_uuid": subnet.get("uuid") or nic.get("subnet_uuid") or "",
          "subnet_type": subnet.get("subnet_type") or "",
          "vpc": vpc_name,
          "vpc_uuid": vpc_uuid,
          "vpc_type": vpc_type,
          "host": vm.get("host") or "",
          "host_uuid": vm.get("host_uuid") or "",
          "cluster": vm.get("cluster") or "",
          "cluster_uuid": vm.get("cluster_uuid") or "",
          "matched_by": "virtual_nic",
      })
    results.append({
        "ip": query,
        "found": bool(matches),
        "matches": matches,
    })
  return results


def collect_queries(positional, repeated, ip_file):
  raw = []
  for value in list(positional or []) + list(repeated or []):
    raw.extend(str(value or "").split(","))
  if ip_file:
    try:
      handle = sys.stdin if ip_file == "-" else open(ip_file, "r")
      with handle:
        for line in handle:
          line = line.split("#", 1)[0]
          raw.extend(line.replace(",", " ").split())
    except Exception as exc:
      raise ValueError("cannot read %s: %s" % (ip_file, exc))
  queries, seen, invalid = [], set(), []
  for item in raw:
    text = str(item or "").strip()
    if not text:
      continue
    ip = canonical_ip(text)
    if not ip:
      invalid.append(text)
      continue
    if ip not in seen:
      seen.add(ip)
      queries.append(ip)
  if invalid:
    raise ValueError("invalid IP address(es): %s" % ", ".join(invalid))
  return queries


def write_tsv(results, columns=COLUMNS, show_header=True):
  writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
  if show_header:
    writer.writerow(columns)
  for result in results:
    if not result["matches"]:
      row = {key: "" for key in columns}
      row["ip"] = result["ip"]
      row["vm"] = "NOT_FOUND"
      writer.writerow([row[key] for key in columns])
      continue
    for match in result["matches"]:
      writer.writerow([match.get(key, "") for key in columns])


def write_json(results):
  payload = {
      "queries": [result["ip"] for result in results],
      "results": results,
      "unmatched": [result["ip"] for result in results if not result["found"]],
  }
  json.dump(payload, sys.stdout, indent=2)
  sys.stdout.write("\n")


def _idf_entity(entity_type, uid, attrs):
  values = []
  for key, value in attrs.items():
    if isinstance(value, bool):
      wrapped = {"bool_value": value}
    elif isinstance(value, int):
      wrapped = {"int64_value": str(value)}
    elif isinstance(value, (list, tuple)):
      wrapped = {"str_list": {"value_list": list(value)}}
    else:
      wrapped = {"str_value": str(value)}
    values.append({"name": key, "value": wrapped})
  return {
      "entity_guid": {"entity_type_name": entity_type, "entity_id": uid},
      "attribute_data_map": values,
  }


def self_test():
  vm_a = "11111111-1111-1111-1111-111111111111"
  vm_b = "22222222-2222-2222-2222-222222222222"
  nic_a = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
  nic_b = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
  nic_c = "cccccccc-cccc-cccc-cccc-cccccccccccc"
  nic_d = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
  subnet_overlay = "33333333-3333-3333-3333-333333333333"
  subnet_vlan = "44444444-4444-4444-4444-444444444444"
  subnet_vlan_advanced = "66666666-6666-6666-6666-666666666666"
  vpc = "55555555-5555-5555-5555-555555555555"

  parsed = {"entity": [
      _idf_entity("vm", vm_a, {
          "vm_name": "vm-a", "power_state": "on",
          "node": "host-uuid", "node_name": "host-a",
          "cluster": "cluster-uuid", "cluster_name": "cluster-a",
      }),
      _idf_entity("vm", vm_b, {"vm_name": "vm-b"}),
  ]}
  vm_rows = [map_vm(row) for row in loaded_rows(parsed)]

  parsed = {"entity": [
      _idf_entity("virtual_nic", nic_a, {
          "vm": vm_a, "mac_address": "50:6b:8d:00:00:01",
          "virtual_network": subnet_overlay,
          "ipv4_addresses": ["192.168.2.26"],
      }),
      _idf_entity("virtual_nic", nic_b, {
          "vm": vm_a, "mac_address": "50:6b:8d:00:00:02",
          "virtual_network": subnet_vlan,
          "ipv4_addresses": ["192.168.2.52"],
      }),
      _idf_entity("virtual_nic", nic_c, {
          "vm": vm_b, "mac_address": "50:6b:8d:00:00:03",
          "virtual_network": subnet_overlay,
          "ipv4_addresses": ["192.168.2.88"],
          "ipv6_addresses": ["2001:db8::88"],
      }),
      _idf_entity("virtual_nic", nic_d, {
          "vm": vm_b, "mac_address": "50:6b:8d:00:00:04",
          "virtual_network": subnet_vlan_advanced,
          "ipv4_addresses": ["192.168.2.89"],
      }),
  ]}
  nic_rows = [map_nic(row) for row in loaded_rows(parsed)]

  parsed = {"entity": [
      _idf_entity("virtual_network", subnet_overlay, {
          "name": "red_subnet_web", "subnet_type": "OVERLAY",
          "advanced_networking": True, "overlay_network_uuid": vpc,
      }),
      _idf_entity("virtual_network", subnet_vlan, {
          "name": "vlan.244", "subnet_type": "VLAN", "vlan_id": "244",
      }),
      _idf_entity("virtual_network", subnet_vlan_advanced, {
          "name": "vlan.245", "subnet_type": "VLAN", "vlan_id": "245",
          "advanced_networking": True,
      }),
  ]}
  subnet_rows = [map_subnet(row) for row in loaded_rows(parsed)]
  vpc_rows = [map_vpc(row) for row in loaded_rows({"entity": [
      _idf_entity("atlas_virtual_network", vpc, {
          "name": "red", "vpc_type": 1,
      }),
  ]})]

  # Multiple IPs, multiple NICs on one VM, all matches for a duplicated IP.
  queries = ["192.168.2.26", "192.168.2.52", "192.168.2.88"]
  results = lookup(queries, vm_rows, nic_rows, subnet_rows, vpc_rows)
  assert [len(item["matches"]) for item in results] == [1, 1, 1]
  first, second, third = [item["matches"][0] for item in results]
  assert first["vm"] == "vm-a" and first["mac"] == "50:6b:8d:00:00:01"
  assert first["vpc"] == "red" and first["subnet"] == "red_subnet_web"
  assert second["vpc"] == BASIC_VLAN_VPC_NAME
  assert second["vpc_type"] == BASIC_VLAN_VPC_NAME
  assert second["vpc_uuid"] == ALL_VLAN_VPC_UUID
  assert third["vm"] == "vm-b" and third["vm_uuid"] == vm_b

  advanced = lookup(
      ["192.168.2.89"], vm_rows, nic_rows, subnet_rows, vpc_rows)[0]
  assert advanced["found"]
  advanced_match = advanced["matches"][0]
  assert advanced_match["vpc"] == ADVANCED_VLAN_VPC_NAME
  assert advanced_match["vpc_type"] == ADVANCED_VLAN_VPC_NAME
  assert advanced_match["vpc_uuid"] == ALL_VLAN_VPC_UUID

  duplicate_nic = dict(nic_rows[2])
  duplicate_nic["uuid"] = "dddddddd-dddd-dddd-dddd-dddddddddddd"
  duplicate = lookup(
      ["192.168.2.88"], vm_rows, nic_rows + [duplicate_nic],
      subnet_rows, vpc_rows)[0]
  assert len(duplicate["matches"]) == 2

  assert canonical_ip("192.168.2.26/32") == "192.168.2.26"
  assert canonical_ip("2001:0DB8::88") == "2001:db8::88"
  assert canonical_ip("not-an-ip") == ""
  rows, err = parse_idf_stdout(
      'I1221 log line\n{"entity": []}\n')
  assert rows == [] and not err
  rows, err = parse_idf_stdout("NotFound: 18")
  assert rows == [] and not err
  assert collect_queries(
      ["192.168.2.26,192.168.2.88"], ["192.168.2.26"], "") == [
          "192.168.2.26", "192.168.2.88"]
  print("self-test ok")
  return 0


def main(argv=None):
  parser = argparse.ArgumentParser(
      description="Resolve VM, VPC, subnet, and MAC for one or more IPs.")
  parser.add_argument(
      "ips", nargs="*", metavar="IP",
      help="IP address; may be repeated or comma-separated.")
  parser.add_argument(
      "--ip", dest="ip_opts", action="append", default=[], metavar="IP",
      help="IP address; may be repeated or comma-separated.")
  parser.add_argument(
      "--ip-file", default="",
      help="Read IPs from this file ('-' for stdin), one per line or comma-separated.")
  parser.add_argument(
      "-o", "--output", choices=("tsv", "json"), default="tsv",
      help="Output format: tsv (default) or json. '-o json' is '--json'.")
  parser.add_argument(
      "--json", action="store_true", help="JSON output with all match details.")
  parser.add_argument(
      "--verbose", action="store_true",
      help="Include all UUID/type columns in TSV output.")
  parser.add_argument(
      "--no-header", action="store_true",
      help="Suppress the TSV header row.")
  parser.add_argument("--idfcli", default="", help="idfcli binary path.")
  parser.add_argument(
      "--idfcli-dir", "--idfcli_dir", default="",
      help="Read <entity_type>.json files from this directory instead of idfcli.")
  parser.add_argument("--timeout", type=int, default=120,
                      help="Per-idfcli timeout in seconds (default 120).")
  parser.add_argument("--self-test", action="store_true",
                      help="Run offline parser/lookup tests.")
  args = parser.parse_args(argv)

  if args.self_test:
    return self_test()
  try:
    queries = collect_queries(args.ips, args.ip_opts, args.ip_file)
  except ValueError as exc:
    log(str(exc))
    return 2
  if not queries:
    parser.error("at least one IP is required")

  file_dir = os.path.abspath(args.idfcli_dir) if args.idfcli_dir else ""
  binary = idfcli_bin(args.idfcli)
  if file_dir:
    if not os.path.isdir(file_dir):
      log("idfcli dir not found: %s" % file_dir)
      return 2
  elif not os.path.isfile(binary) and not shutil.which(binary):
    log("idfcli not found (tried %s)" % ", ".join(IDF_BINS))
    return 2

  timeout = max(5, int(args.timeout))
  nic_rows, nic_error = fetch_first(NIC_TYPES, binary, timeout, file_dir)
  if nic_error and not nic_rows:
    log("virtual_nic: %s" % nic_error)
    return 2
  vm_rows, vm_error = fetch_first(VM_TYPES, binary, timeout, file_dir)
  subnet_rows, subnet_error = fetch_first(
      SUBNET_TYPES, binary, timeout, file_dir)
  vpc_rows, vpc_error = fetch_first(VPC_TYPES, binary, timeout, file_dir)
  for label, error in (
      ("vm", vm_error), ("subnet", subnet_error), ("vpc", vpc_error)):
    if error:
      log("WARN %s: %s" % (label, error))

  results = lookup(
      queries,
      [map_vm(row) for row in vm_rows],
      [map_nic(row) for row in nic_rows],
      [map_subnet(row) for row in subnet_rows],
      [map_vpc(row) for row in vpc_rows],
  )
  if args.json or args.output == "json":
    write_json(results)
  else:
    write_tsv(
        results,
        columns=VERBOSE_COLUMNS if args.verbose else COLUMNS,
        show_header=not args.no_header,
    )
  return 1 if any(not result["found"] for result in results) else 0


if __name__ == "__main__":
  sys.exit(main())