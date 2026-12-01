"""Offline reference policy: synthetic fixtures, not verified source provenance."""
from dataclasses import dataclass
from enum import Enum

class Finding(str, Enum):
    MATCH='MATCH'; EXCLUDED='EXCLUDED'; UNKNOWN='UNKNOWN'
    SUPPORT='SUPPORT'; CONTRADICT='CONTRADICT'; IRRELEVANT='IRRELEVANT'

@dataclass(frozen=True)
class Evidence:
    authority: str
    record: str
    revision: str
    finding: Finding

def canonical(rows, allowed):
    unique = {}
    for row in rows:
        if row.authority not in allowed or not row.record or not row.revision:
            raise ValueError('untrusted or incomplete evidence identity')
        key = (row.authority, row.record, row.revision)
        if key in unique and unique[key] != row.finding:
            raise ValueError('conflicting evidence identity')
        unique[key] = row.finding
    return unique

def patch_disposition(rows, required_revision):
    """Evidence applicability, not a security certification."""
    unique = canonical(rows, {'VENDOR', 'OSV'})
    current = [(authority,finding) for (authority,_,revision),finding in unique.items() if revision == required_revision]
    if any(f not in {Finding.SUPPORT, Finding.CONTRADICT, Finding.UNKNOWN, Finding.IRRELEVANT} for _,f in current):
        raise ValueError('invalid patch finding')
    fs = {f for _,f in current}
    if Finding.CONTRADICT in fs:
        return 'DISPUTED' if Finding.SUPPORT in fs else 'REFUTED'
    if fs & {Finding.UNKNOWN}:
        return 'INSUFFICIENT'
    if {a for a,f in current if f == Finding.SUPPORT} == {'VENDOR','OSV'}:
        return 'SUPPORTED_FOR_REVIEWED_SCOPE'
    return 'INSUFFICIENT'
