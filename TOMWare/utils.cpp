// utils.cpp
#include "utils.h"


bool IsPointer(ADDRINT value) {
    // Checks if the value is an accessible pointer
    return PIN_CheckReadAccess(reinterpret_cast<void*>(value));
}

bool IsStringPointer(UINT64 addr) {
    if (!IsPointer(addr)) {
        return false; // Invalid pointer
    }

    char* str = reinterpret_cast<char*>(addr);
    for (int i = 0; i < 256; ++i) { // Limit to avoid reading out of context
        if (!PIN_CheckReadAccess(&str[i])) {
            return false; // Part of the string is not accessible
        }
        if (str[i] == '\0') {
            return true; // Found the end of the string
        }
        if (str[i] < 0x20 || str[i] > 0x7E) {
            return false; // Not a printable character
        }
    }
    return false; // Did not find a valid end of string
}


bool IsValidWideString(const std::wstring& str) {
    // Check the minimum size first
    if (str.size() < 3) {
        return false;
    }

    for (wchar_t ch : str) {
        // Allow only alphanumeric ASCII characters and extra allowed characters
        if (!((ch >= L'0' && ch <= L'9') || // Numbers
            (ch >= L'A' && ch <= L'Z') || // Capital letters
            (ch >= L'a' && ch <= L'z') || // Lowercase letters
            ch == L'.' || ch == L'-' || ch == L'_' ||
            ch == L':' || ch == L'\\' || ch == L'/')) {
            return false; // Invalid character found
        }
    }

    return true; // All characters are valid
}


bool IsValidString(const std::string& str) {
    // Check the minimum size first
    if (str.size() < 3) {
        return false;
    }

    for (char ch : str) {
        // Only allow alphanumeric characters ASCII and the extras allowed
        if (!((ch >= '0' && ch <= '9') || // Numbers
            (ch >= 'A' && ch <= 'Z') || // Capital letters
            (ch >= 'a' && ch <= 'z') || // Lowercase letters
            ch == '.' || ch == '-' || ch == '_' ||
            ch == ':' || ch == '\\' || ch == '/')) {
            return false; // Invalid character found
        }
    }

    return true; // All characters are valid
}

std::wstring CopyLPCWSTR(ADDRINT addr) {
    const size_t MAX_STRING_LENGTH = 800; // Set the maximum string length
    wchar_t buffer[MAX_STRING_LENGTH];    // Buffer for storing the copied string
    memset(buffer, 0, sizeof(buffer));    // Initializes the buffer with zeros

    size_t copied = 0;                    // Counter of copied characters

    for (size_t i = 0; i < MAX_STRING_LENGTH - 1; i++) {
        // Use PIN_SafeCopy to copy a single wide character at a time (2 bytes in UTF-16/UCS-2)
        size_t result = PIN_SafeCopy(&buffer[i], reinterpret_cast<const void*>(addr + i * sizeof(wchar_t)), sizeof(wchar_t));

        // If the copy fails or encounters the null terminator, terminate
        if (result != sizeof(wchar_t) || buffer[i] == L'\0') {
            break;
        }

        copied++;
    }

    // Checks if the maximum size has been exceeded
    if (copied == MAX_STRING_LENGTH - 1) {
        //std::wcerr << L"Warning: Wide string copy reached the maximum limit." << std::endl;
    }

    return std::wstring(buffer); // Returns the copied wide string as a std::wstring
}

std::string CopyLPCSTR(ADDRINT addr) {
    const size_t MAX_STRING_LENGTH = 800; // Set the maximum string length
    char buffer[MAX_STRING_LENGTH];       // Buffer for storing the copied string
    memset(buffer, 0, sizeof(buffer));    // Initializes the buffer with zeros

    size_t copied = 0;                    // Contador de bytes copiados

    for (size_t i = 0; i < MAX_STRING_LENGTH - 1; i++) {
        // Use PIN_SafeCopy to copy a single character at a time
        size_t result = PIN_SafeCopy(&buffer[i], reinterpret_cast<const void*>(addr + i), 1);

        // If the copy fails or encounters the null terminator, terminate
        if (result == 0 || buffer[i] == '\0') {
            break;
        }

        copied++;
    }

    // Checks if the maximum size has been exceeded
    if (copied == MAX_STRING_LENGTH - 1) {
        //std::cerr << "Warning: String copy reached the maximum limit." << std::endl;
    }

    return std::string(buffer); // Returns the copied string as a std::string
}

std::string GetStringValueFromRegister(UINT64 value, UINT32 size) {
    std::ostringstream result;

    // Single character case (1 byte)
    if (size == 1) {
        char c = static_cast<char>(value & 0xFF); // Only the least significant byte
        if (c >= 0x20 && c <= 0x7E) { // Checks if it is printable
            result << "'" << c << "'";
        }
        else {
            result << "";
        }
        return result.str();
    }

    // String case (up to 8 bytes)
    const char* str = reinterpret_cast<const char*>(&value);
    bool isString = true;
    for (UINT32 i = 0; i < size && i < 8; ++i) { // Register limit is 8 bytes
        if (str[i] == '\0') { // String termination
            break;
        }
        if (str[i] < 0x20 || str[i] > 0x7E) { // Not printable
            isString = false;
            break;
        }
    }

    if (isString) {
        result << "\"" << std::string(str, size).c_str() << "\""; // Converts to string
    }
    else {
        result << "";
    }

    return result.str();
}

size_t GetSafeWStringLength(ADDRINT addr, size_t maxLen) {
    size_t length = 0;
    wchar_t ch = 0;

    for (; length < maxLen; ++length) {
        // Copy only 1 wchar_t at a time safely
        if (PIN_SafeCopy(&ch, reinterpret_cast<void*>(addr + length * sizeof(wchar_t)), sizeof(wchar_t)) != sizeof(wchar_t)) {
            break; // Failed to access memory -> stop
        }

        if (ch == L'\0') {
            break; // End of the string
        }
    }

    return length;
}

std::wstring ConvertAddrToWideStringSafe(ADDRINT addr, size_t maxLen) {
    std::wstring result;

    size_t length = GetSafeWStringLength(addr, maxLen);
    if (length == 0) return result;

    // Temporary buffer with additional terminator
    std::vector<wchar_t> buffer(length + 1, L'\0');

    // Use &buffer[0] instead of buffer.data() — C++11 compatible
    size_t copied = PIN_SafeCopy(&buffer[0], reinterpret_cast<void*>(addr), (length + 1) * sizeof(wchar_t));
    if (copied >= length * sizeof(wchar_t)) {
        result = std::wstring(&buffer[0]);
    }

    return result;
}


std::wstring ConvertAddrToWideString(ADDRINT addr) {
    if (addr != 0) {
        wchar_t* wideCharStr = reinterpret_cast<wchar_t*>(addr);
        return std::wstring(wideCharStr);
    }
    else {
        return std::wstring();  // Returns an empty string if the address is null
    }
}

std::string ConvertAddrToAnsiString(ADDRINT addr) {
    if (addr != 0) {
        const char* charStr = reinterpret_cast<const char*>(addr);
        return std::string(charStr);
    }
    else {
        return std::string();  // Returns an empty string if the address is null
    }
}

std::string WStringToString(const std::wstring& wstr)
{
    if (wstr.empty())
    {
        return std::string();
    }

    // Gets the required buffer size for the converted string (in UTF-8)
    int sizeNeeded = WindowsAPI::WideCharToMultiByte(
        CP_UTF8, // Code page for UTF-8
        0, // No extra flags
        wstr.data(), // Pointer to the string wide char
        static_cast<int>(wstr.size()), // Comprimento da string wide char
        nullptr, // No output buffer for now (we want to know the size needed)
        0,
        nullptr, // No use of replacement characters
        nullptr // No replacement character return used
    );

    if (sizeNeeded <= 0)
    {
        return std::string();
    }

    // Create an appropriately sized buffer for the resulting string
    std::string result(sizeNeeded, 0);

    // Converts from wide char to a UTF-8 string
    WindowsAPI::WideCharToMultiByte(
        CP_UTF8,
        0,
        wstr.data(),
        static_cast<int>(wstr.size()),
        &result[0],
        sizeNeeded,
        nullptr,
        nullptr
    );

    return result;
}

void LogWString(const std::wstring& wstr) {
    std::string str = WStringToString(wstr);
    LOG("Converted String: %s\n", str.c_str());
}

std::string ExtractModuleName(const std::string& fullPath) {
    size_t lastSlashPos = fullPath.find_last_of("\\/");
    if (lastSlashPos != std::string::npos) {
        return fullPath.substr(lastSlashPos + 1);
    }
    else {
        return fullPath; // Returns the original fullPath if there is no directory separator
    }
}

std::string toUpperCase(const std::string& str) {
    std::string upperCaseStr = str; // Create a copy of the original string
    for (char& c : upperCaseStr) {
        c = std::toupper(static_cast<unsigned char>(c));
    }
    return upperCaseStr;
}

VOID PrintTrace(std::deque<std::string>& threadTraces) {
    std::cout << "Routine Trace:" << std::endl;
    for (const auto& name : threadTraces) {
        std::cout << "  " << name << std::endl;
    }
}


void GetParentProcessName() {
    using namespace WindowsAPI;
    DWORD currentProcessId = GetCurrentProcessId();
    DWORD parentProcessId = 0;

    // Take a snapshot of all processes
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) {
        std::cerr << "Error creating snapshot.\n";
        return;
    }

    PROCESSENTRY32 pe32 = { sizeof(PROCESSENTRY32) };

    if (Process32First(hSnapshot, &pe32)) {
        do {
            if (pe32.th32ProcessID == currentProcessId) {
                parentProcessId = pe32.th32ParentProcessID;
                break;
            }
        } while (Process32Next(hSnapshot, &pe32));
    }

    CloseHandle(hSnapshot);

    if (parentProcessId != 0) {
        // Take another snapshot to look for the parent process
        hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) {
            std::cerr << "Error creating snapshot.\n";
            return;
        }

        if (Process32First(hSnapshot, &pe32)) {
            do {
                if (pe32.th32ProcessID == parentProcessId) {
                    std::wcout << L"Parent process name: " << pe32.szExeFile << L"\n";
                    break;
                }
            } while (Process32Next(hSnapshot, &pe32));
        }

        CloseHandle(hSnapshot);
    }
    else {
        std::cerr << "Parent process not found.\n";
    }
}

std::string getFileName(const std::string& filePath) {
    // Finds the last occurrence of '\' or '/'
    size_t pos = filePath.find_last_of("\\/");

    if (pos != std::string::npos) {
        return filePath.substr(pos + 1);
    }

    return filePath;
}