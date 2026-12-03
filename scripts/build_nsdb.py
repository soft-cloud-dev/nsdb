#!/usr/bin/env python3
import argparse
import collections
import functools
import gzip
import io
import json
import re
import sqlite3
import tarfile
from pathlib import Path

_SAFE_OCTETS = frozenset(b"abcdefghijklmnopqrstuvwxyz0123456789-_")
_ESCAPED_OCTETS = tuple(
    chr(octet) if octet in _SAFE_OCTETS else f"\\{octet:03d}"
    for octet in range(128)
)
_SIMPLE_NAME_RE = re.compile(r"\A[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.?\Z")


# These fixed codes may appear in public CI logs; exception messages may not.
_PUBLIC_VALIDATION_CODES = frozenset(["dns_name_non_ascii","dns_escape_dangling","dns_escape_decimal_range","dns_label_empty","dns_label_too_long","dns_name_too_long","dns_label_non_ascii","ns_target_empty","ns_rdata_extra","ns_target_escape_dangling","ns_target_root","record_blank","record_fields","header_record_fields","apex_hint_missing","apex_hint_unavailable","after_final_soa","soa_owner_class","soa_serial_invalid","soa_serial_mismatch","soa_excess","ns_owner_outside_apex","ns_owner_order","zone_empty","soa_missing","soa_final_missing","archive_empty","archive_member_unreadable","record_fields_comment","record_fields_directive","record_fields_space_delimited","record_fields_missing_tabs","record_fields_partial_tabs","record_fields_mixed_delimiters"])


def classify_record_fields(line: str) -> str:
    """Fixed structural diagnostic only; never expose private record data.

    This is deliberately not a record parser. Every malformed record is
    still rejected; these heuristics identify the probable input shape.
    """
    if not line.strip():
        return "record_blank"
    stripped = line.lstrip()
    if stripped.startswith((";", "#")):
        return "record_fields_comment"
    if stripped.startswith("$"):
        return "record_fields_directive"
    tabs = line.count("\t")
    if tabs == 0:
        if any(char in line for char in " \v\f"):
            return "record_fields_space_delimited"
        return "record_fields_missing_tabs"
    if any(char in line for char in " \v\f"):
        return "record_fields_mixed_delimiters"
    return "record_fields_partial_tabs"



class ZoneValidationError(ValueError):
    """Detailed errors remain private; a fixed code identifies the invariant."""

    def __init__(self, code: str, detail: str):
        if code not in _PUBLIC_VALIDATION_CODES:
            raise ValueError("unknown validation code")
        super().__init__(detail)
        self.code = code


def public_validation_code(exc: BaseException) -> str:
    """Never use exception text or zone-record data in public diagnostics."""
    if isinstance(exc, ZoneValidationError) and exc.code in _PUBLIC_VALIDATION_CODES:
        return exc.code
    if isinstance(exc, UnicodeError):
        return "input_encoding"
    if isinstance(exc, EOFError):
        return "input_truncated"
    if isinstance(exc, OSError):
        return "input_io"
    if isinstance(exc, tarfile.TarError):
        return "archive_error"
    return "unclassified_error"


def _parse_master_name(value: str) -> list[bytes]:
    source = value.strip()
    try:
        source.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ZoneValidationError("dns_name_non_ascii", f"non-ASCII DNS name; expected A-label/master-file form: {value!r}") from exc

    if source == ".":
        return []

    labels: list[bytearray] = [bytearray()]
    index = 0
    while index < len(source):
        char = source[index]
        if char == "\\":
            index += 1
            if index >= len(source):
                raise ZoneValidationError("dns_escape_dangling", f"dangling DNS master-file escape: {value!r}")
            if (
                index + 2 < len(source)
                and source[index : index + 3].isdigit()
            ):
                octet = int(source[index : index + 3], 10)
                if octet > 255:
                    raise ZoneValidationError("dns_escape_decimal_range", f"DNS decimal escape exceeds 255: {value!r}")
                labels[-1].append(octet)
                index += 3
                continue
            labels[-1].append(ord(source[index]))
            index += 1
            continue

        if char == ".":
            if index == len(source) - 1:
                index += 1
                break
            if not labels[-1]:
                raise ZoneValidationError("dns_label_empty", f"empty DNS label: {value!r}")
            labels.append(bytearray())
            index += 1
            continue

        labels[-1].append(ord(char))
        index += 1

    if labels and not labels[-1]:
        raise ZoneValidationError("dns_label_empty", f"empty DNS label: {value!r}")

    result = [bytes(label) for label in labels]
    for label in result:
        if len(label) > 63:
            raise ZoneValidationError("dns_label_too_long", f"DNS label exceeds 63 octets: {value!r}")

    wire_length = 1 + sum(1 + len(label) for label in result)
    if wire_length > 255:
        raise ZoneValidationError("dns_name_too_long", f"DNS name exceeds 255 wire octets: {value!r}")

    return result


def _canonical_label(label: bytes, original: str) -> str:
    if not label.isascii():
        raise ZoneValidationError("dns_label_non_ascii", f"non-ASCII DNS label; expected A-label form: {original!r}")

    lowered = label.lower()

    # DNS label comparison is ASCII case-insensitive (RFC 4343).
    # An xn-- prefix does not require a DNS name, particularly an NS
    # target, to pass Python's legacy IDNA2003 Unicode round-trip.
    # Preserve the exact lowercased ASCII DNS label without decoding it.

    return "".join(_ESCAPED_OCTETS[octet] for octet in lowered)


def normalize_name(value: str) -> str:
    source = value.strip()
    if _SIMPLE_NAME_RE.match(source) is not None:
        name = source[:-1].lower() if source.endswith(".") else source.lower()
        if len(name) <= 253 and (len(name) <= 63 or all(len(label) <= 63 for label in name.split("."))):
            return name
    labels = _parse_master_name(value)
    return ".".join(_canonical_label(label, value) for label in labels)


def dns_canonical_owner_key(value: str) -> tuple[bytes, ...]:
    """RFC 4034 section 6.1: compare wire labels from right to left.

    Compare raw label octets, not dotted strings, to preserve the ordering
    of escaped dots and escaped decimal octets. ASCII case is insignificant.
    """
    source = value.strip()
    if _SIMPLE_NAME_RE.match(source) is not None:
        name = source[:-1].lower() if source.endswith(".") else source.lower()
        if len(name) <= 253:
            labels = name.encode("ascii").split(b".")
            if len(name) <= 63 or all(len(label) <= 63 for label in labels):
                return tuple(reversed(labels))
    return tuple(
        label.lower()
        for label in reversed(_parse_master_name(value))
    )


def _parse_single_name_rdata_core(rdata: str, label: str, owner: str) -> str:
    if "\\" not in rdata:
        parts = rdata.split()
        if not parts:
            raise ZoneValidationError("ns_target_empty", f"{label}: empty NS target for {owner}")
        if len(parts) > 1:
            raise ZoneValidationError("ns_rdata_extra", f"{label}: NS record has extra RDATA fields for {owner}")
        source = parts[0]
    else:
        source = rdata.strip()
        if not source:
            raise ZoneValidationError("ns_target_empty", f"{label}: empty NS target for {owner}")

        escaped = False
        index = 0
        while index < len(source):
            char = source[index]
            if escaped:
                if char.isdigit() and index + 2 < len(source) and source[index : index + 3].isdigit():
                    index += 3
                else:
                    index += 1
                escaped = False
                continue
            if char == "\\":
                escaped = True
                index += 1
                continue
            if char.isspace():
                if source[index:].strip():
                    raise ZoneValidationError("ns_rdata_extra", f"{label}: NS record has extra RDATA fields for {owner}")
                source = source[:index]
                break
            index += 1

        if escaped:
            raise ZoneValidationError("ns_target_escape_dangling", f"{label}: dangling escape in NS target for {owner}")

    target = normalize_name(source)
    if not target:
        raise ZoneValidationError("ns_target_root", f"{label}: root/empty NS target for {owner}")
    return target


@functools.lru_cache(maxsize=65536)
def _cached_valid_ns_rdata(rdata: str) -> str | None:
    """Cache normalized NS target strings for repeated valid RDATA values."""
    try:
        return _parse_single_name_rdata_core(rdata, "", "")
    except ValueError:
        return None


def parse_single_name_rdata(rdata: str, label: str, owner: str) -> str:
    cached = _cached_valid_ns_rdata(rdata)
    if cached is not None:
        return cached
    return _parse_single_name_rdata_core(rdata, label, owner)


def load_special_zones(path: Path) -> tuple[str, ...]:
    zones = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            zones.append(normalize_name(line.split("|", 1)[0]))
    return tuple(sorted(set(zones)))


@functools.lru_cache(maxsize=16)
def _compile_special_zones(zones: tuple[str, ...]):
    """Precompute O(1) TLD and suffix-set structures for special-zone matching."""
    zone_set = frozenset(zones)
    has_root = "" in zone_set
    tlds = frozenset(zone.rsplit(".", 1)[-1] for zone in zone_set if zone)
    return zone_set, tlds, has_root


def _in_compiled_special_zone(
    name: str,
    zone_set: frozenset[str],
    tlds: frozenset[str],
    has_root: bool,
) -> bool:
    if has_root:
        return True
    dot = name.rfind(".")
    tld = name[dot + 1 :] if dot != -1 else name
    if tld not in tlds:
        return False
    if name in zone_set:
        return True
    idx = name.find(".")
    while idx != -1:
        if name[idx + 1 :] in zone_set:
            return True
        idx = name.find(".", idx + 1)
    return False


def in_special_zone(name: str, zones: tuple[str, ...]) -> bool:
    if not zones:
        return False
    if not isinstance(zones, tuple):
        zones = tuple(sorted(zones))
    zone_set, tlds, has_root = _compile_special_zones(zones)
    return _in_compiled_special_zone(name, zone_set, tlds, has_root)


def soa_serial(rdata: str):
    fields = rdata.split()
    if len(fields) < 3:
        return "NA"
    try:
        return str(int(fields[2]))
    except ValueError:
        return "NA"


class Aggregate:
    def __init__(self, db_path: Path, flush_unique: int = 250000, cache_kib: int = 65536):
        self.conn = sqlite3.connect(db_path)
        self.conn.execute("PRAGMA journal_mode=OFF")
        self.conn.execute("PRAGMA synchronous=OFF")
        self.conn.execute("PRAGMA temp_store=MEMORY")
        self.conn.execute(f"PRAGMA cache_size=-{int(cache_kib)}")
        self.conn.execute("PRAGMA page_size=16384")
        self.conn.execute(
            "CREATE TABLE ns_counts (nameserver TEXT PRIMARY KEY, delegations INTEGER NOT NULL) WITHOUT ROWID"
        )
        self.batch = collections.Counter()
        self.flush_unique = flush_unique

    def add(self, nameserver: str):
        self.batch[nameserver] += 1
        if len(self.batch) >= self.flush_unique:
            self.flush()

    def add_many(self, nameservers):
        """Increment counts for a batch of unique nameservers per owner."""
        self.batch.update(nameservers)
        if len(self.batch) >= self.flush_unique:
            self.flush()

    def flush(self):
        if not self.batch:
            return
        self.conn.executemany(
            "INSERT INTO ns_counts(nameserver, delegations) VALUES (?, ?) "
            "ON CONFLICT(nameserver) DO UPDATE SET delegations=delegations+excluded.delegations",
            sorted(self.batch.items()),
        )
        self.conn.commit()
        self.batch.clear()

    def stats(self):
        self.flush()
        row = self.conn.execute("SELECT COUNT(*), COALESCE(SUM(delegations), 0) FROM ns_counts").fetchone()
        return int(row[0]), int(row[1])

    def write(self, path: Path):
        self.flush()
        nameservers_total = 0
        delegation_edges = 0
        with open(path, "w", encoding="utf-8", newline="\n", buffering=1024 * 1024) as fh:
            fh.write("# format=nameserver|delegations\n")
            for name, count in self.conn.execute(
                "SELECT nameserver, delegations FROM ns_counts ORDER BY nameserver"
            ):
                nameservers_total += 1
                delegation_edges += count
                fh.write(f"{name}|{count}\n")
        return nameservers_total, delegation_edges

    def close(self):
        self.conn.close()


def infer_apex_from_filename(filename: str) -> str | None:
    """Use the CZDS zone filename as a trusted apex hint when SOA is not first.

    The common CZDS formats are <tld>.txt.gz and <tld>.zone.gz.
    A filename without a recognized zone suffix is not an apex hint.
    """
    basename = Path(filename).name
    for suffix in (".txt.gz", ".zone.gz", ".txt", ".zone"):
        if basename.lower().endswith(suffix):
            candidate = basename[: -len(suffix)]
            if candidate:
                return normalize_name(candidate)
            break
    return None


def select_zone_inputs(
    zones_dir: Path, excluded_zones: tuple[str, ...] = ()
) -> tuple[list[Path], tuple[str, ...]]:
    """Apply exact, explicit exclusions to the unchanged CZDS download manifest.

    All manifest entries must still exist; only a known temporary exception
    can be omitted from parsing. Preflight and aggregation call this same
    selector to prevent disagreement about coverage.
    """
    requested = set(excluded_zones)
    if requested - {"gov"}:
        raise ValueError("unsupported CZDS zone exclusion")
    manifest = json.loads((zones_dir / "manifest.json").read_text(encoding="utf-8"))
    entries = manifest.get("files", [])
    if not isinstance(entries, list) or not entries:
        raise ValueError("CZDS manifest contains no files")
    selected = []
    found = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("malformed CZDS manifest entry")
        filename = entry.get("filename")
        if not isinstance(filename, str) or not filename or Path(filename).name != filename:
            raise ValueError("CZDS manifest filename must be a basename")
        path = zones_dir / filename
        if path.is_symlink() or not path.is_file():
            raise ValueError("CZDS manifest references missing or nonregular file")
        if infer_apex_from_filename(filename) in requested:
            found.add(infer_apex_from_filename(filename))
        else:
            selected.append(path)
    if requested != found:
        raise ValueError("requested CZDS exclusion was not found in manifest")
    if not selected:
        raise ValueError("no CZDS zones remain after exclusion")
    return sorted(selected), tuple(sorted(found))


def process_zone_stream(
    stream,
    label: str,
    special_zones: tuple[str, ...],
    aggregate: Aggregate,
    expected_apex: str | None = None,
):
    if special_zones:
        if not isinstance(special_zones, tuple):
            special_zones = tuple(sorted(special_zones))
        zone_set, tlds, has_root = _compile_special_zones(special_zones)
    else:
        zone_set = frozenset()
        tlds = frozenset()
        has_root = False

    add_many = getattr(aggregate, "add_many", None)
    add_one = aggregate.add

    records = 0
    apex_hint = normalize_name(expected_apex) if expected_apex is not None else None
    apex = None
    apex_suffix = ""
    first_soa_serial = "NA"
    soa_count = 0
    saw_final_soa = False
    last_record_is_soa = False
    current_owner = None
    current_targets = set()
    previous_owner = None
    previous_owner_canonical_key = None
    plain_order_possible = True
    canonical_order_possible = True
    last_owner_raw = None
    last_owner = ""
    delegated_names = 0
    delegation_edges = 0
    excluded_owners = 0
    excluded_targets = 0

    def flush_owner():
        nonlocal current_owner, current_targets, delegated_names, delegation_edges, excluded_owners, excluded_targets
        if current_owner is None or not current_targets:
            current_owner = None
            current_targets = set()
            return
        if zone_set:
            if _in_compiled_special_zone(current_owner, zone_set, tlds, has_root):
                excluded_owners += 1
                current_owner = None
                current_targets = set()
                return
            excluded = 0
            for target in current_targets:
                if _in_compiled_special_zone(target, zone_set, tlds, has_root):
                    excluded += 1
            if excluded == 0:
                retained = current_targets
            elif excluded == len(current_targets):
                excluded_targets += excluded
                current_owner = None
                current_targets = set()
                return
            else:
                excluded_targets += excluded
                retained = [
                    target
                    for target in current_targets
                    if not _in_compiled_special_zone(target, zone_set, tlds, has_root)
                ]
        else:
            retained = current_targets

        delegated_names += 1
        delegation_edges += len(retained)
        if add_many is not None:
            add_many(retained)
        else:
            for target in retained:
                add_one(target)
        current_owner = None
        current_targets = set()

    for raw in stream:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        line = raw.rstrip("\r\n")
        if not line:
            raise ZoneValidationError("record_blank", f"{label}: blank line violates CZDS zone format")
        fields = line.split("\t", 4)
        if len(fields) != 5:
            raise ZoneValidationError(classify_record_fields(line), f"{label}: expected five tab-separated fields at record {records + 1}")
        owner_raw, ttl, rrclass, rrtype, rdata = fields
        if owner_raw == last_owner_raw:
            owner = last_owner
        else:
            owner = normalize_name(owner_raw)
            last_owner_raw = owner_raw
            last_owner = owner
        rrclass = rrclass.lower()
        rrtype = rrtype.lower()
        records += 1

        if records == 1:
            if rrclass == "in" and rrtype == "soa":
                # The SOA owner is authoritative when a standard header
                # exists; the filename hint is only a fallback.
                apex = owner
            elif apex_hint is not None:
                apex = apex_hint
            else:
                raise ZoneValidationError(
                    "apex_hint_missing",
                    f"{label}: first record is not SOA and zone apex cannot be inferred"
                )
            apex_suffix = "." + apex

        if saw_final_soa:
            raise ZoneValidationError("after_final_soa", f"{label}: records appear after final SOA")

        if rrtype == "soa":
            if owner != apex or rrclass != "in":
                raise ZoneValidationError("soa_owner_class", f"{label}: SOA owner/class conflicts with zone apex {apex}")
            serial = soa_serial(rdata)
            if serial == "NA":
                raise ZoneValidationError("soa_serial_invalid", f"{label}: invalid apex SOA serial")
            if soa_count and serial != first_soa_serial:
                raise ZoneValidationError(
                    "soa_serial_mismatch",
                    f"{label}: mismatched apex SOA serials: {first_soa_serial} versus {serial}"
                )
            soa_count += 1
            if soa_count > 2:
                raise ZoneValidationError("soa_excess", f"{label}: more than two SOA records")
            first_soa_serial = serial
            last_record_is_soa = True
            if soa_count == 2:
                # A second SOA is the duplicated closing record.
                flush_owner()
                saw_final_soa = True
            continue

        last_record_is_soa = False

        if owner == apex:
            # CZDS exports may place apex metadata anywhere after the
            # first SOA. Apex NS records are not child delegations.
            continue

        if rrclass != "in" or rrtype != "ns":
            # Glue and DNSSEC records do not advance delegation-owner
            # grouping or ordering. An unrelated A/AAAA/RRSIG owner may
            # appear between NS records for the same delegation.
            continue

        if current_owner != owner:
            if not owner.endswith(apex_suffix):
                raise ZoneValidationError("ns_owner_outside_apex", f"{label}: NS delegation owner outside zone {apex}: {owner}")
            if canonical_order_possible:
                canonical_key = (
                    tuple(reversed(owner.encode("ascii").split(b".")))
                    if "\\" not in owner
                    else dns_canonical_owner_key(owner_raw)
                )
            else:
                canonical_key = None
            if previous_owner is not None:
                # ICANN specifies alphabetical records, but real CZDS
                # exports use more than one DNS name ordering convention.
                # Accept a zone only while *one entire* delegation stream
                # remains consistently ordered. Returning to an earlier
                # delegation owner is impossible in either sorted order,
                # preventing double counts.
                if owner < previous_owner:
                    plain_order_possible = False
                if canonical_order_possible and canonical_key < previous_owner_canonical_key:
                    canonical_order_possible = False
                if not (plain_order_possible or canonical_order_possible):
                    raise ZoneValidationError(
                        "ns_owner_order",
                        f"{label}: NS delegation owners violate both plain and DNS "
                        f"canonical ordering: {owner} after {previous_owner}"
                    )
            flush_owner()
            current_owner = owner
            previous_owner = owner
            previous_owner_canonical_key = canonical_key

        current_targets.add(parse_single_name_rdata(rdata, label, owner))

    flush_owner()

    if apex is None:
        raise ZoneValidationError("zone_empty", f"{label}: empty zone")
    if soa_count == 0:
        raise ZoneValidationError("soa_missing", f"{label}: no valid apex SOA found")
    if not last_record_is_soa:
        raise ZoneValidationError("soa_final_missing", f"{label}: final SOA missing")

    return {
        "zone": apex,
        "soa_serial": first_soa_serial,
        "records": records,
        "delegated_names": delegated_names,
        "delegation_edges": delegation_edges,
        "locally_served_owners_excluded": excluded_owners,
        "locally_served_ns_targets_excluded": excluded_targets,
    }


def open_text_stream(path: Path):
    with open(path, "rb") as fh:
        magic = fh.read(2)
    if magic == b"\x1f\x8b":
        return gzip.open(path, "rt", encoding="utf-8", newline="")
    return open(path, "rt", encoding="utf-8", newline="", buffering=1024 * 1024)


def process_input(path: Path, special_zones, aggregate):
    rows = []
    if tarfile.is_tarfile(path):
        with tarfile.open(path, "r:*") as tar:
            members = [m for m in tar.getmembers() if m.isfile()]
            if not members:
                raise ZoneValidationError("archive_empty", f"{path}: tar contains no zone files")
            for member in sorted(members, key=lambda m: m.name):
                raw = tar.extractfile(member)
                if raw is None:
                    raise ZoneValidationError("archive_member_unreadable", f"{path}: cannot read {member.name}")
                with io.TextIOWrapper(raw, encoding="utf-8", newline="") as text:
                    rows.append(
                        process_zone_stream(
                            text, f"{path.name}:{member.name}", special_zones,
                            aggregate, expected_apex=infer_apex_from_filename(member.name),
                        )
                    )
    else:
        with open_text_stream(path) as text:
            rows.append(
                process_zone_stream(
                    text, path.name, special_zones, aggregate,
                    expected_apex=infer_apex_from_filename(path.name),
                )
            )
    return rows


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--zones-dir", required=True, type=Path)
    p.add_argument("--special-zones", required=True, type=Path)
    p.add_argument("--private-counts", required=True, type=Path)
    p.add_argument("--coverage", required=True, type=Path)
    p.add_argument("--counts", required=True, type=Path)
    p.add_argument("--exclude-zone", choices=("gov",), action="append", default=[])
    args = p.parse_args()

    files, excluded = select_zone_inputs(args.zones_dir, tuple(args.exclude_zone))
    coverage_complete = "false" if excluded else "true"
    excluded_text = ",".join(excluded) if excluded else "none"

    args.private_counts.parent.mkdir(parents=True, exist_ok=True)
    args.coverage.parent.mkdir(parents=True, exist_ok=True)
    args.counts.parent.mkdir(parents=True, exist_ok=True)

    special_zones = load_special_zones(args.special_zones)
    db_path = args.private_counts.with_name(args.private_counts.name + ".sqlite.tmp")
    if db_path.exists():
        db_path.unlink()
    aggregate = Aggregate(db_path)
    coverage = []

    try:
        for path in sorted(files):
            coverage.extend(process_input(path, special_zones, aggregate))
        nameservers_total, delegation_edges = aggregate.write(args.private_counts)
    finally:
        aggregate.close()
        if db_path.exists():
            db_path.unlink()

    coverage.sort(key=lambda row: row["zone"])
    if len({row["zone"] for row in coverage}) != len(coverage):
        raise SystemExit("duplicate zone apex detected across CZDS inputs")

    delegated_names = sum(row["delegated_names"] for row in coverage)
    excluded_owners = sum(row["locally_served_owners_excluded"] for row in coverage)
    excluded_targets = sum(row["locally_served_ns_targets_excluded"] for row in coverage)
    edges_from_coverage = sum(row["delegation_edges"] for row in coverage)
    if delegation_edges != edges_from_coverage:
        raise SystemExit("aggregate delegation edge count does not match coverage totals")

    with open(args.coverage, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("# format=zone|soa_serial|records|delegated_names|delegation_edges\n")
        fh.write(f"# coverage_complete={coverage_complete}\n")
        fh.write(f"# excluded_zones={excluded_text}\n")
        for row in coverage:
            fh.write(
                f"{row['zone']}|{row['soa_serial']}|{row['records']}|"
                f"{row['delegated_names']}|{row['delegation_edges']}\n"
            )

    with open(args.counts, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(f"coverage_complete={coverage_complete}\n")
        fh.write(f"excluded_zones={excluded_text}\n")
        fh.write(f"zones={len(coverage)}\n")
        fh.write(f"delegated_names={delegated_names}\n")
        fh.write(f"delegation_edges={delegation_edges}\n")
        fh.write(f"nameservers_total={nameservers_total}\n")
        fh.write(f"locally_served_owners_excluded={excluded_owners}\n")
        fh.write(f"locally_served_ns_targets_excluded={excluded_targets}\n")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # GitHub Actions logs are public and exception text may contain licensed RDATA.
        raise SystemExit(
            f"NSDB aggregation failed (reason={public_validation_code(exc)})"
        ) from None
