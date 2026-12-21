#include "YaraTOMWare.h"
int RunYara(std::string _rules_file, std::string _target_file, std::ofstream& OutFile, std::vector<std::string>& matched)
{
    // Loading API from YARA dynamically to avoid errors or conflicts between the windows.h library and pin.h
    using namespace YaraAPI;

    // Convert the strings to wchar_t*
    const wchar_t* rules_file = ConvertToWideString(_rules_file);
    const wchar_t* target_file = ConvertToWideString(_target_file);

    // LoadLibrary and obtain pointers to YARA functions
    HMODULE hYaraLib = LoadLibrary(L"yaraCdef64.dll");
    if (hYaraLib == NULL) {
        std::cout << "Error loading API from YARA." << std::endl;
        delete[] rules_file;
        delete[] target_file;
        return 1;
    }

    typedef int (*RunYaraFunc)(const wchar_t*, const wchar_t*, YARA_OUTPUT*);
    RunYaraFunc dynamic_run_yara = (RunYaraFunc)GetProcAddress(hYaraLib, "run_yara");
    if (dynamic_run_yara == NULL) {
        std::cout << "Error loading function run_yara from API from YARA." << std::endl;
        if (hYaraLib)
            FreeLibrary(hYaraLib);
        delete[] rules_file;
        delete[] target_file;
        return 1;
    }

    typedef void (*FreeYaraOutputFunc)(YARA_OUTPUT* output);
    FreeYaraOutputFunc dynamic_free_yara_output = (FreeYaraOutputFunc)GetProcAddress(hYaraLib, "free_yara_output");
    if (dynamic_free_yara_output == NULL) {
        std::cout << "Error loading function free_yara_output from API from YARA." << std::endl;
        if (hYaraLib)
            FreeLibrary(hYaraLib);
        delete[] rules_file;
        delete[] target_file;
        return 1;
    }

    YARA_OUTPUT output;
    int result = dynamic_run_yara(rules_file, target_file, &output);

    if (result == ERROR_SUCCESS)
    {
        OutFile << std::endl << "[+] Rules YARA..." << std::endl;
        OutFile << " Matches found: " << output.match_count << std::endl;
        OutFile << " Rules matched: " << std::endl;

        // Iterate over rule matches
        RULE_MATCH* rule = output.rule_matches;
        while (rule)
        {
            std::string ruleid = rule->identifier;
            if (ruleid.find("Obsidium") != std::string::npos) {
                matched.push_back("Obsidium");
            }
            
            OutFile << "        " << rule->identifier << std::endl;
            STRING_MATCH* sm = rule->string_matches;
            OutFile << std::hex << std::uppercase;
            while (sm)
            {
                OutFile << "            String: " << sm->identifier << " no offset 0x" << sm->offset << std::endl;
                sm = sm->next;
            }
            OutFile << std::dec << std::nouppercase;
            rule = rule->next;
        }
        OutFile << "[*] Conclu�do" << std::endl << std::endl;

        // Frees the memory allocated by API
        dynamic_free_yara_output(&output);
    }
    else
    {
        std::cerr << "Error scanning YARA: " << result << std::endl;

        // Handle compilation errors
        ERROR_MESSAGE* error_msg = output.compiler_results.error_list;
        while (error_msg)
        {
            std::cerr << "Compiler error in file " << error_msg->file_name << " on line " << error_msg->line_number << L": " << error_msg->message << std::endl;
            error_msg = error_msg->next;
        }

        // Handle execution errors
        EXECUTION_ERROR* exec_error = output.execution_errors;
        while (exec_error)
        {
            std::cerr << "Execution error: " << exec_error->message << std::endl;
            exec_error = exec_error->next;
        }

        // Frees the memory allocated by API
        dynamic_free_yara_output(&output);
    }

    if (hYaraLib)
        FreeLibrary(hYaraLib);

    // Frees wide string memory
    delete[] rules_file;
    delete[] target_file;

    return 0;
}
