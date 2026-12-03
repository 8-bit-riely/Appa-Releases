#pragma once
#include "linux_window.h"
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include "include/cef_browser.h"
#include "include/cef_values.h"

namespace appa_ui {
const char* Shortcut(const CefKeyEvent& key,bool web);
struct TrustedConfig {
    HWND owner{};
    std::filesystem::path assets, research_cache;
    int api_port{};
    std::string session_token, csrf_token;
    std::function<void(CefRefPtr<CefDictionaryValue>)> emit;
    bool verify_import=false; // Also exercise the packaged private import worker in smoke mode.
};

// Construct and call from CEF's browser-process UI thread. Keep alive until
// both children have sent trustedClosed. Parent window owns the window sizes.
class TrustedViews {
public:
    explicit TrustedViews(TrustedConfig config);
    ~TrustedViews();
    void Create();
    void Layout(CefRect toolbar, CefRect research, bool show_research);
    void ToolbarState(CefRefPtr<CefDictionaryValue> state);
    void AddressFocus();
    void FindFocus();
    void SavePassage(CefRefPtr<CefDictionaryValue> request);
    void ShowSaved(const std::string& query);
    void ExploreSearch(const std::string& query);
    void Close();
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
