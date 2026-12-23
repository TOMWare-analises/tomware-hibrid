subject_id: BEN_03
sha256: 01b7fb5bbcbfcd9b5db2444a35ce92dcfc8196a216de4273f87d38cca098a458
observed_sha256: 01B7FB5BBCBFCD9B5DB2444A35CE92DCFC8196A216DE4273F87D38CCA098A458
pe_path: C:\TOMWare\samples\benign\01b7fb5bbcbfcd9b5db2444a35ce92dcfc8196a216de4273f87d38cca098a458.exe
api_or_rva:
extract_path: C:\TOMWare\pack31_identify\cases\BEN_03\imports.txt
identified: false
why_not_just_counter: string or IAT hit is a lead, not a case study. identified stays false until a human cites API or RVA and an extract.
comment_ids: M3, M2
scan_status: scanned
iat_hits: msys-2.0.dll!memcmp; KERNEL32.dll!GetModuleHandleA
string_hits: GetModuleHandle ascii=2 utf16=0; memcmp ascii=2 utf16=0
