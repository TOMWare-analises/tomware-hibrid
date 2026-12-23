subject_id: MAL_12
sha256: 2378b573c7799fac6884657f5df6d524f47aed4e5348c9104a4943ce6276653b
observed_sha256: 2378B573C7799FAC6884657F5DF6D524F47AED4E5348C9104A4943CE6276653B
pe_path: C:\TOMWare\malwares\infected\2378b573c7799fac6884657f5df6d524f47aed4e5348c9104a4943ce6276653b.exe
api_or_rva:
extract_path: C:\TOMWare\pack31_identify\cases\MAL_12\imports.txt
identified: false
why_not_just_counter: string or IAT hit is a lead, not a case study. identified stays false until a human cites API or RVA and an extract.
comment_ids: M3, M2
scan_status: scanned
iat_hits: KERNEL32.dll!GetModuleHandleA; USER32.dll!FindWindowA
string_hits: GetModuleHandle ascii=3 utf16=0; FindWindow ascii=3 utf16=0
