package vmloot

// RestGaps honestly states what vmloot does NOT do, per the framework's honesty
// contract. It is surfaced in the command output and mirrored in the UI card.
func RestGaps() []string {
	return []string{
		"NTDS.dit (Active Directory ESE database) is NOT parsed — use `vmloot extract` to pull it, then process offline (secretsdump/gosecretsdump).",
		"Memory snapshots (.vmem/.vmsn/.vsv) are NOT parsed — no offline-LSASS extraction (future work).",
		"VMDK: only flat and monolithicSparse. streamOptimized (compressed), ESXi multi-extent, and delta/snapshot chains are NOT merged (need the parent).",
		"VHDX: the write-ahead log is NOT replayed; differencing (HasParent) chains are NOT merged (base disk only).",
		"VHD: differencing disks are NOT merged (base or fixed/dynamic only).",
		"NTFS: compressed/sparse $DATA is read as zeros; encrypted (EFS) files are not decrypted; alternate data streams are ignored.",
		"BitLocker/ReFS volumes are not supported (no NTFS boot sector to parse).",
		"DPAPI: only machine masterkeys under S-1-5-18 are auto-unlocked (via DPAPI_SYSTEM). Per-user masterkeys need the user's password/hash — recover the hive hashes first, then unlock offline.",
		"Improvement over qemu-nbd tooling: reads are surgical no-mount (no root, no full-disk copy) and support pass-the-hash over the mesh (Go SMB2, not qemu-nbd).",
	}
}
