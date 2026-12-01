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

@gl.contract_interface
class AnchorAPI:
    class View:
        def get_case(self,case_id: str) -> str: ...
        def get_protocol_version(self) -> str: ...
    class Write:
        pass

@gl.contract_interface
class TribunalAPI:
    class View:
        def get_decision(self,case_id: str) -> str: ...
        def get_anchor(self) -> str: ...
        def get_protocol_version(self) -> str: ...
    class Write:
        pass

class DeploymentGate(gl.Contract):
    anchor: Address
    tribunal: Address
    records: TreeMap[str,str]

    def __init__(self,anchor_address: str,tribunal_address: str):
        self.anchor=Address(anchor_address)
        self.tribunal=Address(tribunal_address)

    def _current(self,case_id: str):
        a=AnchorAPI(self.anchor).view()
        t=TribunalAPI(self.tribunal).view()
        if a.get_protocol_version()!="patchquorum-anchor-v2" or t.get_protocol_version()!="patchquorum-tribunal-v2" or t.get_anchor()!=self.anchor.as_hex.lower():
            raise Exception("incompatible contract binding")
        scope=json.loads(a.get_case(case_id))
        d=json.loads(t.get_decision(case_id))
        if scope.get("case_id")!=case_id or d.get("case_id")!=case_id or d.get("anchor")!=self.anchor.as_hex.lower() or d.get("scope_hash")!=scope.get("scope_hash") or not d.get("decision_hash") or not d.get("revision"):
            raise Exception("no matching consensus decision")
        return scope,d

    def _key(self,case_id: str,revision: int):
        return case_id+":"+str(revision)

    @gl.public.view
    def get_bindings(self) -> str:
        return encode({"anchor":self.anchor.as_hex.lower(),"tribunal":self.tribunal.as_hex.lower()})

    @gl.public.view
    def get_record(self,case_id: str,revision: u32) -> str:
        return self.records.get(self._key(case_id,int(revision)),"{}")

    @gl.public.write
    def request_trial(self,case_id: str,revision: u32) -> None:
        scope,d=self._current(case_id)
        if signer()!=scope["owner"] or d["revision"]!=int(revision) or d["status"]!="SUPPORTED_FOR_REVIEWED_SCOPE":
            raise Exception("owner and current supported decision required")
        k=self._key(case_id,int(revision))
        if k in self.records: raise Exception("already requested")
        self.records[k]=encode({"case_id":case_id,"revision":int(revision),"decision_hash":d["decision_hash"],"owner":scope["owner"],"reviewer":scope["reviewer"],"status":"REQUESTED"})

    @gl.public.write
    def approve_trial(self,case_id: str,revision: u32) -> None:
        scope,d=self._current(case_id)
        k=self._key(case_id,int(revision))
        r=json.loads(self.records.get(k,"{}"))
        if signer()!=scope["reviewer"] or d["revision"]!=int(revision) or d["status"]!="SUPPORTED_FOR_REVIEWED_SCOPE" or r.get("decision_hash")!=d["decision_hash"] or r.get("status")!="REQUESTED":
            raise Exception("current supported request and reviewer required")
        r["status"]="APPROVED"
        self.records[k]=encode(r)

    @gl.public.write
    def revoke_trial(self,case_id: str,revision: u32) -> None:
        k=self._key(case_id,int(revision))
        r=json.loads(self.records.get(k,"{}"))
        if signer() not in (r.get("owner"),r.get("reviewer")) or r.get("status") not in ("REQUESTED","APPROVED"):
            raise Exception("cannot revoke")
        r["status"]="REVOKED"
        self.records[k]=encode(r)

    @gl.public.write
    def consume_trial(self,case_id: str,revision: u32) -> None:
        scope,d=self._current(case_id)
        k=self._key(case_id,int(revision))
        r=json.loads(self.records.get(k,"{}"))
        if signer()!=scope["owner"] or d["revision"]!=int(revision) or d["status"]!="SUPPORTED_FOR_REVIEWED_SCOPE" or r.get("decision_hash")!=d["decision_hash"] or r.get("status")!="APPROVED":
            raise Exception("no current usable approval")
        r["status"]="CONSUMED"
        self.records[k]=encode(r)

    @gl.public.view
    def get_trial_status(self,case_id: str,revision: u32) -> str:
        r=json.loads(self.records.get(self._key(case_id,int(revision)),"{}"))
        if not r: return "{}"
        scope,d=self._current(case_id)
        r["usable"]=r["status"]=="APPROVED" and d["revision"]==int(revision) and d["decision_hash"]==r["decision_hash"] and d["status"]=="SUPPORTED_FOR_REVIEWED_SCOPE"
        return encode(r)
