#include "Measurement.h"

void testGetTickCountConsistency(int numCalls, const std::function<void()>& preHook, const std::wstring& logFile)
{
    if (numCalls <= 1) {
        std::cerr << "numCalls must be > 1 to calculate differences.\n";
        return;
    }

    // ---------- 1) Collection ------------------------------------
    std::vector<DWORD> tickValues;
    tickValues.reserve(numCalls);

    for (int i = 0; i < numCalls; ++i) {
        if (preHook) preHook();
        tickValues.push_back(GetTickCount());
    }

    // ---------- 2) Intervals --------------------------------
    std::vector<DWORD> diff;
    diff.reserve(numCalls - 1);
    for (size_t i = 1; i < tickValues.size(); ++i)
        diff.push_back(tickValues[i] - tickValues[i - 1]);

    // ---------- 3) Statistics ---------------------------
    auto minmax = std::minmax_element(diff.begin(), diff.end());
    auto minIt = minmax.first;
    auto maxIt = minmax.second;

    double mean = std::accumulate(diff.begin(), diff.end(), 0.0) / diff.size();

    double var = 0.0;
    for (DWORD d : diff) {
        double delta = static_cast<double>(d) - mean;
        var += delta * delta;
    }
    var /= (diff.size() - 1);               // sample variance
    double stddev = std::sqrt(var);

    bool consistent = std::all_of(diff.begin(), diff.end(),
        [&](DWORD d) { return d == diff.front(); });

    // ---------- 4) On-screen output ---------------------------
    auto printVec = [](const std::vector<DWORD>& v) {
        for (size_t i = 0; i < v.size(); ++i)
            std::cout << '[' << i << "] " << v[i] << '\n';
        };

    std::cout << "GetTickCount values (ms):\n";   printVec(tickValues);
    std::cout << "\nIntervals (ms):\n";              printVec(diff);

    std::cout << "\nGetTickCount calls "
        << (consistent ? "have a" : "do not have a")
        << " constant range.\n";

    std::cout << std::fixed << std::setprecision(2)
        << "\n--- Statistics (ms) ---\n"
        << "N samples : " << diff.size() << '\n'
        << "Mean       : " << mean << '\n'
        << "Variance   : " << var << '\n'
        << "Std. dev.  : " << stddev << '\n'
        << "Min        : " << *minIt << '\n'
        << "Max        : " << *maxIt << "\n\n";

    // ---------- 5) Write to the log -------------------------------
    std::wofstream log(logFile, std::ios::app);
    if (!log) {
        std::wcerr << L"Failed to open log file: " << logFile << L'\n';
        return;
    }

    // Readable timestamp
    auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm tmNow{};
    localtime_s(&tmNow, &now);   // dest, src

    log << L"\n=== Execution on " << std::put_time(&tmNow, L"%Y-%m-%d %H:%M:%S") << L" ===\n";

    log << L"numCalls = " << numCalls << L", consistent = " << (consistent ? L"true" : L"false") << L"\n";

    log << L"GetTickCount values (ms): ";
    for (DWORD v : tickValues) log << v << L' ';
    log << L'\n';

    log << L"Intervals (ms): ";
    for (DWORD d : diff)       log << d << L' ';
    log << L'\n';

    log << std::fixed << std::setprecision(2)
        << L"Mean=" << mean << L", Var=" << var
        << L", SD=" << stddev << L", Min=" << *minIt << L", Max=" << *maxIt << L"\n";
}

