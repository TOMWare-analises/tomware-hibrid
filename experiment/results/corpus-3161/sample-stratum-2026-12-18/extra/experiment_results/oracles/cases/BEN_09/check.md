subject_id: BEN_09
sha256: 06084d89d2ec270b7d550423b53c4df2c60c432462be9ab322f8d4d806554480
observed_sha256: 06084D89D2EC270B7D550423B53C4DF2C60C432462BE9AB322F8D4D806554480
pe_path: C:\TOMWare\samples\benign\06084d89d2ec270b7d550423b53c4df2c60c432462be9ab322f8d4d806554480.exe
api_or_rva:
extract_path: C:\TOMWare\pack31_identify\cases\BEN_09\imports.txt
identified: false
why_not_just_counter: string or IAT hit is a lead, not a case study. identified stays false until a human cites API or RVA and an extract.
comment_ids: M3, M2
scan_status: scanned
iat_hits: msys-2.0.dll!memcmp; KERNEL32.dll!GetModuleHandleA; KERNEL32.dll!GetModuleHandleW
string_hits: GetModuleHandle ascii=4 utf16=0; memcmp ascii=2 utf16=0
