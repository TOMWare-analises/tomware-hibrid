subject_id: BEN_13
sha256: 070b43c6e5dfb7a92fafa30206fa4dd6361c3bad52e7d533a2827c3918c73d93
observed_sha256: 070B43C6E5DFB7A92FAFA30206FA4DD6361C3BAD52E7D533A2827C3918C73D93
pe_path: C:\TOMWare\samples\benign\070b43c6e5dfb7a92fafa30206fa4dd6361c3bad52e7d533a2827c3918c73d93.exe
api_or_rva:
extract_path: C:\TOMWare\pack31_identify\cases\BEN_13\imports.txt
identified: false
why_not_just_counter: string or IAT hit is a lead, not a case study. identified stays false until a human cites API or RVA and an extract.
comment_ids: M3, M2
scan_status: scanned
iat_hits: msys-2.0.dll!memcmp; KERNEL32.dll!GetModuleHandleA; KERNEL32.dll!GetModuleHandleW
string_hits: GetModuleHandle ascii=4 utf16=0; memcmp ascii=2 utf16=0
