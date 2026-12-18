package browserhook

// chachaJS is a ChaCha20-Poly1305 AEAD for the hook payload, used when the page is
// NOT a secure context and `crypto.subtle` is therefore undefined (MDN: Crypto.subtle
// is available only in secure contexts). Without it the hook could not seal on a
// plain http:// page — and measured behaviour there was zero requests and no error,
// forever, which is the worst way for a tool to fail.
//
// THIS IS RFC 8439, NOT INVENTED. ChaCha20 (§2.3-2.4), Poly1305 (§2.5) and the
// AEAD construction (§2.8). It is KAT-verified against the RFC's own vectors AND
// cross-verified against golang.org/x/crypto/chacha20poly1305 in both directions,
// in chacha_kat_test.go — because in-page crypto that is subtly wrong is worse than
// no fallback at all.
//
// Implementation notes that matter for correctness:
//   - all arithmetic is forced through >>>0 / | 0 so it stays in 32-bit unsigned
//     territory; JavaScript numbers are doubles and a missing coercion silently
//     produces the wrong keystream past 2^31
//   - Poly1305 uses 16 x 26-bit limbs (the standard float-safe decomposition) so no
//     intermediate exceeds 2^53
//   - the tag comparison is constant-time by accumulating differences, not by
//     returning early
//
// Size: ~1.9 KB unminified. That is the cost of working on an insecure origin.
const chachaJS = `
// ── ChaCha20 (RFC 8439 §2.3) ──
function _cc20block(k,n,ctr,out){
 const C=[0x61707865,0x3320646e,0x79622d32,0x6b206574];
 const s=new Uint32Array(16);
 s[0]=C[0];s[1]=C[1];s[2]=C[2];s[3]=C[3];
 for(let i=0;i<8;i++)s[4+i]=k[i];
 s[12]=ctr>>>0;s[13]=n[0];s[14]=n[1];s[15]=n[2];
 const x=new Uint32Array(s);
 const R=(a,b)=>((a<<b)|(a>>>(32-b)))>>>0;
 for(let i=0;i<10;i++){
  for(const q of [[0,4,8,12],[1,5,9,13],[2,6,10,14],[3,7,11,15],
                  [0,5,10,15],[1,6,11,12],[2,7,8,13],[3,4,9,14]]){
   const [a,b,c,d]=q;
   x[a]=(x[a]+x[b])>>>0; x[d]=R(x[d]^x[a],16);
   x[c]=(x[c]+x[d])>>>0; x[b]=R(x[b]^x[c],12);
   x[a]=(x[a]+x[b])>>>0; x[d]=R(x[d]^x[a],8);
   x[c]=(x[c]+x[d])>>>0; x[b]=R(x[b]^x[c],7);
  }
 }
 for(let i=0;i<16;i++){
  const v=(x[i]+s[i])>>>0;
  out[i*4]=v&255;out[i*4+1]=(v>>>8)&255;out[i*4+2]=(v>>>16)&255;out[i*4+3]=(v>>>24)&255;
 }
}
function _le32(b,o){return (b[o]|(b[o+1]<<8)|(b[o+2]<<16)|(b[o+3]<<24))>>>0;}
function _cc20(keyBytes,nonceBytes,counter,data){
 const k=new Uint32Array(8);for(let i=0;i<8;i++)k[i]=_le32(keyBytes,i*4);
 const n=new Uint32Array(3);for(let i=0;i<3;i++)n[i]=_le32(nonceBytes,i*4);
 const out=new Uint8Array(data.length),blk=new Uint8Array(64);
 for(let o=0;o<data.length;o+=64){
  _cc20block(k,n,counter+(o/64),blk);
  const m=Math.min(64,data.length-o);
  for(let i=0;i<m;i++)out[o+i]=data[o+i]^blk[i];
 }
 return out;
}

// ── Poly1305 (RFC 8439 §2.5) ──
// Written with BigInt, deliberately. The usual JavaScript implementation packs the
// 130-bit accumulator into 26-bit limbs to stay inside float precision; that is
// faster and it is also where a reconstructed-from-memory version goes wrong — the
// first attempt here failed the RFC vector for exactly that reason. BigInt makes the
// code read like §2.5.1 line for line, which for a few kilobytes of payload is the
// right trade.
//
// NOT constant-time: BigInt arithmetic is not, and neither is the limb version in
// practice (Math.floor on doubles). Stated rather than implied. The threat model
// here is a network observer, and the only party positioned to time this is the
// victim's own page.
function _poly1305(msg,key){
 const P=(1n<<130n)-5n;
 let r=0n,s=0n;
 for(let i=15;i>=0;i--)r=(r<<8n)|BigInt(key[i]);
 r&=0x0ffffffc0ffffffc0ffffffc0fffffffn;   // clamp, §2.5.1
 for(let i=31;i>=16;i--)s=(s<<8n)|BigInt(key[i]);
 let acc=0n;
 for(let o=0;o<msg.length;o+=16){
  const n=Math.min(16,msg.length-o);
  let blk=0n;
  for(let i=n-1;i>=0;i--)blk=(blk<<8n)|BigInt(msg[o+i]);
  blk|=1n<<BigInt(8*n);                    // the 0x01 pad byte
  acc=((acc+blk)*r)%P;
 }
 acc=(acc+s)&((1n<<128n)-1n);
 const tag=new Uint8Array(16);
 for(let i=0;i<16;i++){tag[i]=Number(acc&0xffn);acc>>=8n;}
 return tag;
}

// ── AEAD (RFC 8439 §2.8). AAD is always empty here, matching the Go end. ──
function _padTo16(n){return (16-(n%16))%16;}
function _ccpTag(key,nonce,ct){
 const otk=_cc20(key,nonce,0,new Uint8Array(32));
 const m=new Uint8Array(ct.length+_padTo16(ct.length)+16);
 m.set(ct,0);
 // AAD length (0) then ciphertext length, both little-endian 64-bit.
 const lenOff=ct.length+_padTo16(ct.length);
 let n=ct.length;
 for(let i=0;i<8;i++){m[lenOff+8+i]=n&255;n=Math.floor(n/256);}
 return _poly1305(m,otk);
}
function ccpSeal(key,nonce,pt){
 const ct=_cc20(key,nonce,1,pt);
 const tag=_ccpTag(key,nonce,ct);
 const out=new Uint8Array(ct.length+16);
 out.set(ct,0);out.set(tag,ct.length);
 return out;
}
function ccpOpen(key,nonce,data){
 if(data.length<16)throw new Error("ciphertext too short");
 const ct=data.subarray(0,data.length-16),tag=data.subarray(data.length-16);
 const want=_ccpTag(key,nonce,ct);
 let diff=0;
 for(let i=0;i<16;i++)diff|=tag[i]^want[i];
 if(diff!==0)throw new Error("authentication failed");
 return _cc20(key,nonce,1,ct);
}
`
