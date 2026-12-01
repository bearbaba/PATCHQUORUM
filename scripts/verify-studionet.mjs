import {createClient} from "genlayer-js";
import {studionet} from "genlayer-js/chains";
const client=createClient({chain:studionet});
const tribunal="0x732B0C53B62D8ffA0a7F08d7a79C0E346F5eFfDC",gate="0x6C6B8A37072c42520684B45057D78Cc34fC4b08f";
async function read(address,functionName,args=[]){
  return client.readContract({address,functionName,args});
}
const version=await read(tribunal,"get_protocol_version");
if(version!=="patchquorum-tribunal-v1")throw Error("Unexpected tribunal protocol: "+JSON.stringify(version));
const raw=await read(gate,"get_bindings");
const binding=typeof raw==="string"?JSON.parse(raw):raw;
if(String(binding?.tribunal).toLowerCase()!==tribunal.toLowerCase())throw Error("Gate binding mismatch: "+JSON.stringify(binding));
console.log(JSON.stringify({network:"Studionet",tribunal,gate,version,binding,check:"READ_ONLY_BINDING_VERIFIED"},null,2));
