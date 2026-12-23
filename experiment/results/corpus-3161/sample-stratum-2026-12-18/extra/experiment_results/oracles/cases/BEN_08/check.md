subject_id: BEN_08
sha256: 05d9189362107c05acf2a5e422829eb5a74fccc2b7f663d7ddc8959eb916be96
observed_sha256: 05D9189362107C05ACF2A5E422829EB5A74FCCC2B7F663D7DDC8959EB916BE96
pe_path: C:\TOMWare\samples\benign\05d9189362107c05acf2a5e422829eb5a74fccc2b7f663d7ddc8959eb916be96.exe
api_or_rva:
extract_path: C:\TOMWare\pack31_identify\cases\BEN_08\imports.txt
identified: false
why_not_just_counter: string or IAT hit is a lead, not a case study. identified stays false until a human cites API or RVA and an extract.
comment_ids: M3, M2
scan_status: scanned
iat_hits: api-ms-win-core-sysinfo-l1-1-0.dll!GetTickCount; api-ms-win-core-libraryloader-l1-1-0.dll!GetModuleHandleW; api-ms-win-core-profile-l1-1-0.dll!QueryPerformanceCounter
string_hits: GetTickCount ascii=1 utf16=0; QueryPerformanceCounter ascii=1 utf16=0; GetModuleHandle ascii=1 utf16=0
