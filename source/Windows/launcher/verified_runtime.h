#pragma once
#include <filesystem>
#include <memory>

std::filesystem::path user_root();
std::filesystem::path create_private_directory(const std::filesystem::path& parent,
                                               const std::filesystem::path& leaf);
void verify_distribution(const std::filesystem::path& install_dir);

class VerifiedRuntime {
    struct Locks;
    std::unique_ptr<Locks> locks_;
public:
    std::filesystem::path path;
    VerifiedRuntime(const std::filesystem::path& install_dir, const std::filesystem::path& root);
    ~VerifiedRuntime();
    VerifiedRuntime(const VerifiedRuntime&) = delete;
    VerifiedRuntime& operator=(const VerifiedRuntime&) = delete;
};
