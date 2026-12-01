# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }
from genlayer import *
import json
import hashlib

def encode(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"))

def digest(value):
    return hashlib.sha256(encode(value).encode()).hexdigest()

def token(value, limit):
    return bool(value) and len(value)<=limit and all(c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._" for c in value)

def signer():
    return gl.message.sender_address.as_hex.lower()

def address(value):
    return Address(value).as_hex.lower()

class ReleaseAnchor(gl.Contract):
    cases: TreeMap[str,str]

    def __init__(self):
        pass

    @gl.public.write
    def open_case(self,case_id: str,osv_id: str, cve: str, usn: str, ecosystem: str, package: str, version: str,reviewer: str) -> None:
        if osv_id != usn or not token(osv_id,100) or not cve.startswith("CVE-") or not token(cve,32) or not usn.startswith("USN-") or not token(usn,32):
            raise Exception("invalid advisory identity")
        if not ecosystem.startswith("Ubuntu:") or len(ecosystem)>60 or not token(package,100) or not version.strip() or len(version)>100 or any(c in version for c in "\n\r\t"):
            raise Exception("invalid Ubuntu package scope")
        if len(case_id)!=32 or any(c not in "0123456789abcdef" for c in case_id) or case_id in self.cases:
            raise Exception("invalid or duplicate case ID")
        owner=signer()
        reviewer_address=address(reviewer)
        if reviewer_address==owner or reviewer_address=="0x"+"0"*40:
            raise Exception("independent nonzero reviewer required")
        scope={"case_id":case_id,"owner":owner,"reviewer":reviewer_address,"osv_id":osv_id.strip(),"cve":cve.strip(),"usn":usn.strip(),"ecosystem":ecosystem.strip(),"package":package.strip(),"version":version.strip()}
        scope["scope_hash"]=digest(scope)
        self.cases[case_id]=encode(scope)

    @gl.public.view
    def get_case(self,case_id: str) -> str:
        return self.cases.get(case_id,"{}")

    @gl.public.view
    def get_protocol_version(self) -> str:
        return "patchquorum-anchor-v1"
