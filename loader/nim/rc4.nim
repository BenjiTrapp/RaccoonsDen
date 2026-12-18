## rc4.nim — standard RC4 (KSA + PRGA), byte-for-byte compatible with Go's
## crypto/rc4 and pkg/loaderpack.rc4Crypt. RC4 is its own inverse, so this both
## encrypts and decrypts.
##
## This is OBFUSCATION, not confidentiality: the key is baked into the loader
## that ships with the payload. See loader/nim/README.md and pkg/loaderpack's
## package doc — do not read it as a security boundary.

proc rc4Crypt*(key, data: openArray[byte]): seq[byte] =
  doAssert key.len > 0, "rc4: empty key"
  var s: array[256, int]
  for i in 0 .. 255:
    s[i] = i
  var j = 0
  for i in 0 .. 255:
    j = (j + s[i] + int(key[i mod key.len])) and 0xff
    swap(s[i], s[j])

  result = newSeq[byte](data.len)
  var a = 0
  j = 0
  for n in 0 ..< data.len:
    a = (a + 1) and 0xff
    j = (j + s[a]) and 0xff
    swap(s[a], s[j])
    let k = s[(s[a] + s[j]) and 0xff]
    result[n] = data[n] xor byte(k)
