#include "permit.hpp"
#include "transport.hpp"

#include <asio/signal_set.hpp>
#include <sodium.h>

#include <csignal>
#include <iostream>
#include <string_view>

namespace {
constexpr auto usage = "Usage: flayer keygen KEY | id KEY | check CONFIG | run CONFIG\n"
                       "       flayer forward tcp|udp|both LISTEN TARGET [SOURCE_CIDRS]\n"
                       "       flayer signer PRIVATE_KEY\n"
                       "       flayer grant PRIVATE_KEY SERVICE_ID REVISION EXPIRY_UNIX IDS|none\n";
}

int main(int argc, char** argv) {
    using namespace flayer;
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--help") {
            std::cout << usage;
            return 0;
        }
        if (argc < 2) {
            std::cerr << usage;
            return 2;
        }
        if (sodium_init() < 0)
            throw std::runtime_error("libsodium initialization failed");
        const std::string_view action(argv[1]);
        if (action == "grant" && argc == 7) {
            std::cout << sign_permit(argv[2], argv[3], argv[4], argv[5], argv[6]) << '\n';
            return 0;
        }
        const bool direct = action == "forward" && (argc == 5 || argc == 6);
        if (!direct && argc != 3) {
            std::cerr << usage;
            return 2;
        }
        if (action == "signer") {
            std::cout << generate_signer(argv[2]) << '\n';
            return 0;
        }
        if (action == "id") {
            std::cout << Codec(argv[2], Protocol::udp, Role::entry).service_id() << '\n';
            return 0;
        }
        if (action == "keygen") {
            generate_key(argv[2]);
            return 0;
        }
        if (!direct && action != "run" && action != "check") {
            std::cerr << usage;
            return 2;
        }
        auto cfg = direct ? single_mapping(argv[2], argv[3], argv[4], argc == 6 ? argv[5] : "")
                          : load_config(argv[2]);
        if (action == "check") {
            if (cfg.role == Role::entry || cfg.role == Role::exit) {
                Codec validation(cfg.key, cfg.protocol, cfg.role, cfg.numbered());
                if (cfg.permit)
                    verify_permit(*cfg.permit, validation.service_id(), cfg.mask(), 0,
                                  PermitUse::check);
            }
            std::cout << "Configuration OK\n";
            return 0;
        }
        std::signal(SIGPIPE, SIG_IGN);
        std::cout << std::unitbuf;
        Loop io;
        asio::signal_set signals(io, SIGTERM, SIGINT);
        signals.async_wait([&io](Error, int) { io.stop(); });
        std::unique_ptr<Service> service;
        if (cfg.role == Role::forward)
            service = make_direct(io, std::move(cfg.direct));
        else if (cfg.role == Role::relay)
            service = make_relay(io, cfg);
        else
            service = make_forwarder(io, cfg);
        asio::signal_set updates(io, SIGHUP, SIGUSR1, SIGUSR2);
        std::function<void(Error, int)> update = [&](Error ec, int signum) {
            if (ec)
                return;
            try {
                if (signum == SIGUSR1) {
                    service->report();
                } else if (signum == SIGUSR2 || cfg.role == Role::forward) {
                    if (direct)
                        throw std::runtime_error("no configuration file in command-line mode");
                    service->reconfigure(load_config(argv[2]));
                    std::cout << "reloaded\n";
                } else {
                    service->reload();
                }
            } catch (const std::exception& e) {
                std::cerr << "reload-rejected " << e.what() << '\n';
            }
            updates.async_wait(update);
        };
        updates.async_wait(update);
        std::cout << "ready\n";
        io.run();
        service->report();
    } catch (const std::exception& e) {
        std::cerr << "flayer: " << e.what() << '\n';
        return 1;
    }
}
