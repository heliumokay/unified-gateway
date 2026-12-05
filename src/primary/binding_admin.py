from __future__ import annotations
import hashlib,hmac,json
from pathlib import Path
from typing import Any,Mapping

BUILD_ID = "unified-gateway-binding-admin"
ISSUER="unified-gateway-admin"
AUDIENCE="unified-gateway-kernel"
DOMAIN=b"unified-gateway/binding-decommission/1\x00"

class BindingAdminProofError(RuntimeError):
    code="UPSTREAM_DECOMMISSION_PROOF_INVALID"

def _canonical(v:Any)->bytes:
    return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(",",":"),default=str).encode()

def load_hmac_key(path:str|Path)->bytes:
    try: key=bytes.fromhex(Path(path).read_text().strip())
    except ValueError as exc: raise BindingAdminProofError("admin HMAC key must be hexadecimal") from exc
    if len(key)!=32: raise BindingAdminProofError("admin HMAC key must be exactly 32 bytes")
    return key

def key_id(key:bytes)->str:
    return hashlib.sha256(key).hexdigest()

def _material(generation:int,binding_sha256:str,proof:Mapping[str,Any])->dict[str,Any]:
    auth=dict(proof.get("signed_authority") or {}); auth.pop("signature",None)
    return {"generation":int(generation),"binding_sha256":str(binding_sha256),
      "proof_id":str(proof.get("proof_id") or ""),
      "authenticated_actor":str(proof.get("authenticated_actor") or ""),
      "recorded_at":str(proof.get("recorded_at") or ""),
      "reason":str(proof.get("reason") or ""),"signed_authority":auth}

def sign_decommission_proof(*,generation:int,binding_sha256:str,proof_id:str,
    authenticated_actor:str,recorded_at:str,reason:str,key:bytes)->dict[str,Any]:
    auth={"issuer":ISSUER,"audience":AUDIENCE,"key_id":key_id(key)}
    proof={"proof_id":proof_id,"authenticated_actor":authenticated_actor,
      "recorded_at":recorded_at,"reason":reason,"signed_authority":auth}
    sig="hmac-sha256:"+hmac.new(key,DOMAIN+_canonical(_material(generation,binding_sha256,proof)),hashlib.sha256).hexdigest()
    proof["signed_authority"]={**auth,"signature":sig}
    return proof

class BindingAdminProofVerifier:
    def __init__(self,key:bytes)->None:
        if len(key)!=32: raise BindingAdminProofError("admin HMAC key must be exactly 32 bytes")
        self._key=bytes(key); self._key_id=key_id(key)

    @classmethod
    def from_file(cls,path:str|Path)->"BindingAdminProofVerifier":
        return cls(load_hmac_key(path))

    def verify(self,*,generation:int,binding_sha256:str,proof:Mapping[str,Any])->None:
        for field in ("proof_id","authenticated_actor","recorded_at","reason"):
            if not str(proof.get(field) or "").strip():
                raise BindingAdminProofError(f"decommission proof field required: {field}")
        auth=proof.get("signed_authority")
        if not isinstance(auth,Mapping): raise BindingAdminProofError("signed authority required")
        if auth.get("issuer")!=ISSUER or auth.get("audience")!=AUDIENCE:
            raise BindingAdminProofError("decommission authority mismatch")
        if str(auth.get("key_id") or "")!=self._key_id:
            raise BindingAdminProofError("decommission key id mismatch")
        supplied=str(auth.get("signature") or "")
        expected="hmac-sha256:"+hmac.new(
            self._key,DOMAIN+_canonical(_material(generation,binding_sha256,proof)),hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(supplied,expected):
            raise BindingAdminProofError("decommission signature mismatch")
