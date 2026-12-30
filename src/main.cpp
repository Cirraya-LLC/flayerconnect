#include "cli/console.hpp"
#include "cli/dns.hpp"
#include "cli/doctor.hpp"
#include "control/managed.hpp"
#include "control/managed_watch.hpp"
#include "overlay/service.hpp"
#include "platform/addresses.hpp"
#include "platform/kernel.hpp"
#include "platform/network.hpp"
#include "platform/udp_batch.h"
#include "routing/drill.hpp"
#include "routing/quota.hpp"
#include "security/device.hpp"
#include "security/permit.hpp"
#include "topology/mesh.hpp"
#include "topology/pool.hpp"
#include "topology/protect.hpp"
#include "transport/rendezvous.hpp"
#include "transport/transport.hpp"

#include <asio/signal_set.hpp>
#include <pthread.h>
#include <sodium.h>
#include <unistd.h>

#include <charconv>
#include <csignal>
#include <iostream>
#include <string_view>

namespace {
#ifdef FLAYER_HAVE_DEVICE_TLS
constexpr bool device_tls = true;
#else
constexpr bool device_tls = false;
#endif
constexpr auto usage =
    "flayer menu   中文终端向导。直接在终端运行 flayer 也可打开\n"
    "flayer gui    本机图形控制台。添加 --demo 可体验双线路故障切换\n\n"
    "Usage: flayer menu|gui [--demo | --sessions DIR | --bundle DIR | NAME=CONFIG ...] [--edit]\n"
    "       flayer keygen KEY | id KEY | check CONFIG | run CONFIG\n"
    "       flayer control init|serve|invite|approve|revoke|block|allow|mode|list|show|events ...\n"
    "       flayer control policy OWNER [FILE] [--apply] | control access OWNER NAME PEER\n"
    "       flayer join INVITATION NODE | sync NODE [--watch] | status NODE [--json]\n"
    "       flayer up NODE [--interval SECONDS] [--tun-fd N]\n"
    "       flayer network init PLAN DIRECTORY | network relay-plan PLAN DIRECTORY\n"
    "       flayer network show NODE [--json]\n"
    "       flayer network route NODE DESTINATION_IP | run NODE [--tun-fd N]\n"
    "       flayer device-keygen PATH | device-public PATH | device-id CONFIG\n"
    "       flayer --version | version [--json]\n"
    "       flayer doctor [--json] [CONFIG]\n"
    "       flayer metrics [--format json|prometheus] [LOG|-]\n"
    "       flayer service check CONFIG | install NAME CONFIG [--autostart] [--no-restart]\n"
    "       flayer service start|stop|restart|reload|reload-permit|restore|status NAME\n"
    "       flayer service enable|disable|uninstall NAME\n"
    "       flayer service logs NAME [--lines N] | metrics NAME [--format json|prometheus]\n"
    "       flayer forward tcp|udp|both LISTEN TARGET [SOURCE_CIDRS]\n"
    "              IP:PORT or IP:FIRST-LAST, brackets around IPv6 addresses\n"
    "       flayer explain CONFIG SOURCE_IP [SERVICE_ID]\n"
    "       flayer drill CONFIG SOURCE_IP [SERVICE_ID]\n"
    "       flayer lab [tcp|udp] [--mode compare|auto|economy|duplicate|adaptive|best] [--json]\n"
    "       flayer quota create FILE LIMIT | update FILE [OPTIONS] | show FILE\n"
    "       flayer dns check CONFIG | lookup CONFIG NAME A|AAAA SOURCE | pipe CONFIG\n"
    "       flayer dns health CHECKS STATUS [--interval SECONDS] [--valid-for SECONDS]\n"
    "       flayer plan MESH_FILE\n"
    "       flayer pool init PROFILE MESH DIRECTORY | pool stage DIRECTORY MESH [REVISION]\n"
    "       flayer pool publish DIRECTORY REVISION | pool renew DIRECTORY\n"
    "       flayer pool install CLIENT_DIRECTORY NAME [SESSIONS_DIRECTORY]\n"
    "       flayer pool ingress-key CLIENT_KEY IP:BASE KEY\n"
    "       flayer pool sign KEY GROUP REVISION EXPIRY_UNIX MESH OUTPUT\n"
    "       flayer pool inspect GROUP PUBLIC_KEY FILE | pool status CONFIG\n"
    "       flayer pool fetch GROUP PUBLIC_KEY HTTPS_URL OUTPUT [CA_FILE]\n"
    "       flayer pair MANIFEST NEW_DIRECTORY\n"
    "       flayer protect MANIFEST NEW_DIRECTORY\n"
    "              MANIFEST or pool PROFILE may include auth device and rekey-seconds 5..86400\n"
    "       flayer hardware | kernel\n"
    "       flayer ips | net [--sample-ms MILLISECONDS]\n"
    "       flayer --cpu N COMMAND ... (Linux)\n"
    "       flayer signer PRIVATE_KEY\n"
    "       flayer grant PRIVATE_KEY SERVICE_ID REVISION EXPIRY_UNIX IDS|none\n";
} // namespace

int main(int argc, char** argv) {
    using namespace flayer;
    try {
        if (argc == 2 &&
            (std::string_view(argv[1]) == "--version" || std::string_view(argv[1]) == "version")) {
            std::cout << "flayer " FLAYER_VERSION "\n";
            return 0;
        }
        if (argc == 2 && std::string_view(argv[1]) == "--help") {
            std::cout << usage;
            return 0;
        }
        if (argc >= 4 && std::string_view(argv[1]) == "--cpu") {
            unsigned cpu = 0;
            const std::string_view arg(argv[2]);
            const auto [p, ec] = std::from_chars(arg.data(), arg.data() + arg.size(), cpu);
            if (ec != std::errc{} || p != arg.data() + arg.size())
                throw std::runtime_error("invalid CPU ID");
            if (const int error = fc_bind_cpu(cpu))
                throw std::system_error(error, std::generic_category(), "cannot bind CPU");
            argc -= 2;
            argv += 2;
        }
        if (argc < 2) {
            if (isatty(STDIN_FILENO) && isatty(STDOUT_FILENO))
                launch_console(Console::menu, argc, argv);
            std::cerr << usage;
            return 2;
        }
        const std::string_view action(argv[1]);
        // A service manager may report the PID before configuration loading or
        // binding finishes. Queue control requests until the loop owns them.
        sigset_t previous_mask{};
        if (action == "run" || action == "forward") {
            sigset_t control{};
            sigemptyset(&control);
            for (int signal : {SIGHUP, SIGUSR1, SIGUSR2})
                sigaddset(&control, signal);
            if (const int error = pthread_sigmask(SIG_BLOCK, &control, &previous_mask))
                throw std::system_error(error, std::generic_category(), "defer control signals");
        }
        if (sodium_init() < 0)
            throw std::runtime_error("libsodium initialization failed");
        if (action == "version" && argc == 3 && std::string_view(argv[2]) == "--json") {
            std::cout << "{\"schema_version\":1,\"version\":\"" FLAYER_VERSION "\",\"pool_https\":"
                      << std::boolalpha << pool_https_supported()
                      << ",\"device_tls\":" << device_tls << ",\"network\":" << device_tls
                      << ",\"control\":" << device_tls
#ifdef FLAYER_HAVE_BPF
                      << ",\"bpf\":true"
#else
                      << ",\"bpf\":false"
#endif
                      << ",\"udp_relay_batch\":" << fc_udp_capacity()
                      << ",\"transport_version\":2,\"udp_service_max\":" << max_datagram_payload
                      << "}\n";
            return 0;
        }
        if (action == "_control")
            return control_command(argc, argv);
        if (action == "control" || action == "join" || action == "sync" || action == "up" ||
            action == "status") {
            if (!device_tls)
                throw std::runtime_error("control requires a build with device TLS support");
            launch_console(Console::control, argc, argv);
        }
        if (action == "metrics")
            launch_console(Console::metrics, argc, argv);
        if (action == "service")
            launch_console(Console::service, argc, argv);
        if (action == "doctor")
            return doctor_command(argc, argv);
        if (action == "quota")
            return quota_command(argc, argv);
        if (action == "dns") {
            if (argc >= 3 && std::string_view(argv[2]) == "health")
                launch_console(Console::dns_health, argc - 1, argv + 1);
            return dns_command(argc, argv);
        }
        if (action == "pool")
            return pool_command(argc, argv);
        if (action == "menu")
            launch_console(Console::menu, argc, argv);
        if (action == "gui")
            launch_console(Console::gui, argc, argv);
        if (action == "lab")
            launch_console(Console::lab, argc, argv);
        if (action == "network")
            return overlay_command(argc, argv);
        if (action == "net")
            return network_command(argc, argv);
        if (action == "ips" && argc == 2) {
            for (const auto& item : local_addresses())
                std::cout << "interface=" << item.device << " address=" << item.address.to_string()
                          << " family=" << (item.address.is_v4() ? 4 : 6)
                          << " loopback=" << item.address.is_loopback() << '\n';
            return 0;
        }
        if (action == "kernel" && argc == 2) {
            Kernel::capabilities(std::cout);
            return 0;
        }
        if (action == "hardware" && argc == 2) {
            const auto& cpu = *fc_hardware();
            const auto& tuning = *fc_runtime();
            std::cout << "profile=" << tuning.name << " family=" << cpu.family
                      << " model=" << cpu.model << " cache_line=" << cpu.cache_line
                      << " l2_kib=" << cpu.l2_kib << " rank=" << fc_isa_name(tuning.isa)
                      << " buffers_per_class=" << tuning.buffers
                      << " udp_relay_batch=" << fc_udp_capacity() << " sse2=" << cpu.has_sse2
                      << " avx2=" << cpu.has_avx2 << " avx512f=" << cpu.has_avx512
                      << " neon=" << cpu.has_neon
                      << " aes256gcm=" << crypto_aead_aes256gcm_is_available()
                      << " pool_https=" << pool_https_supported() << " device_tls=" << device_tls
#ifdef FLAYER_HAVE_BPF
                      << " bpf=1"
#else
                      << " bpf=0"
#endif
                      << '\n';
            return 0;
        }
        if (action == "protect" && argc == 4) {
            deploy(Deployment::protect, argv[2], argv[3]);
            std::cout << "Created private access, origin and gateway directories\n";
            return 0;
        }
        if (action == "pair" && argc == 4) {
            deploy(Deployment::pair, argv[2], argv[3]);
            std::cout << "Created private entry and exit directories\n";
            return 0;
        }
        if (action == "plan" && argc == 3) {
            const auto mesh = read_mesh(argv[2]);
            for (const auto& r : mesh.routes)
                std::cout << "path id=" << +r.path.id << " chain=" << r.path.chain
                          << " penalty_ms=" << r.path.penalty_ms << " standby=" << r.path.standby
                          << '\n';
            return 0;
        }
        if ((action == "explain" || action == "drill") && (argc == 4 || argc == 5)) {
            auto cfg = load_config(argv[2]);
            if (cfg.role != Role::entry)
                throw std::runtime_error(std::string(action) + " expects an entry");
            ServiceId id = 0;
            if (argc == 5) {
                std::string_view s(argv[4]);
                const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), id);
                if (ec != std::errc{} || p != s.data() + s.size() || !id)
                    throw std::runtime_error("invalid service ID");
            }
            const auto ip = asio::ip::make_address(argv[3]);
            if (action == "drill") {
                drill(cfg, ip, id, std::cout);
                return 0;
            }
            auto policy = cfg.policy_for(ip, id);
            const auto allowed = cfg.device_mode() ? validate_config(cfg) : cfg.eligible();
            if (policy && !(policy->allowed &= allowed))
                policy.reset();
            std::cout << "carrier=" << cfg.carrier_for(ip) << " service=" << id;
            if (!policy) {
                std::cout << " rule=denied\n";
                return 0;
            }
            std::cout << " mode=" << mode_name(policy->mode) << " paths=";
            bool first = true;
            for (PathId path = 1; path <= max_paths; ++path)
                if (bit(path) & policy->allowed) {
                    std::cout << (first ? "" : ",") << +path;
                    first = false;
                }
            std::cout << '\n';
            return 0;
        }
        if (action == "grant" && argc == 7) {
            std::cout << sign_permit(argv[2], argv[3], argv[4], argv[5], argv[6]) << '\n';
            return 0;
        }
        const bool direct = action == "forward" && (argc == 5 || argc == 6);
        int tun_fd = -1;
        if (action == "run" && argc == 5 && std::string_view(argv[3]) == "--tun-fd") {
            const std::string_view arg(argv[4]);
            const auto [end, ec] = std::from_chars(arg.data(), arg.data() + arg.size(), tun_fd);
            if (ec != std::errc{} || end != arg.data() + arg.size() || tun_fd < 3)
                throw std::runtime_error("expected --tun-fd N with N >= 3");
        } else if (!direct && argc != 3) {
            std::cerr << usage;
            return 2;
        }
        if (action == "signer") {
            std::cout << generate_signer(argv[2]) << '\n';
            return 0;
        }
        if (action == "device-keygen") {
            std::cout << generate_device_key(argv[2]) << '\n';
            return 0;
        }
        if (action == "device-public") {
            std::cout << device_public(argv[2]) << '\n';
            return 0;
        }
        if (action == "device-id") {
            const auto cfg = load_config(argv[2]);
            if (!cfg.device_mode())
                throw std::runtime_error("device-id requires a device endpoint");
            std::cout << endpoint_id(cfg) << '\n';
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
        if (tun_fd >= 0 && !cfg.overlay)
            throw std::runtime_error("--tun-fd requires role network");
        if (cfg.ip_policy && action == "run")
            throw std::runtime_error("run the network node directory, not a peer config");
        auto report_cipher = [&cfg] {
            if (cfg.role == Role::entry || cfg.role == Role::exit)
                std::cout << "cipher=" << cipher_name(cfg.cipher)
                          << (cfg.cipher == Cipher::none ? " WARNING: authenticated plaintext" : "")
                          << '\n';
            if (cfg.device_mode())
                std::cout << "peer-key=" << (cfg.device_revoked() ? "revoked" : "pinned")
                          << " rekey-seconds=" << cfg.rekey_seconds << '\n';
        };
        if (action == "check") {
            validate_config(cfg);
            std::cout << "Configuration OK\n";
            report_cipher();
            return 0;
        }
        std::signal(SIGPIPE, SIG_IGN);
        std::cout << std::unitbuf;
        report_cipher();
        Kernel kernel(cfg);
        Loop io;
        asio::signal_set signals(io, SIGTERM, SIGINT);
        signals.async_wait([&io](Error, int) { io.stop(); });
        std::unique_ptr<Service> service;
        if (cfg.overlay)
            service = make_overlay(io, cfg, tun_fd);
        else if (cfg.mesh)
            service = make_mesh(io, cfg);
        else if (cfg.role == Role::forward)
            service = make_direct(io, std::move(cfg.direct));
        else if (cfg.role == Role::rendezvous)
            service = make_rendezvous(io, cfg);
        else if (cfg.role == Role::relay)
            service = make_relay(io, cfg);
        else
            service = make_forwarder(io, cfg);
        std::unique_ptr<ManagedWatch> membership;
        if (cfg.overlay && cfg.overlay->managed)
            membership = std::make_unique<ManagedWatch>(io, *service, cfg.overlay);
        auto report = [&] {
            service->flush_usage();
            std::cout << "snapshot version=1 role=" << role_name(cfg.role) << '\n';
            kernel.report(std::cout);
            if (membership)
                membership->report();
            service->report();
        };
        asio::signal_set updates(io, SIGHUP, SIGUSR1, SIGUSR2);
        std::function<void(Error, int)> update = [&](Error ec, int signum) {
            if (ec)
                return;
            try {
                if (signum == SIGUSR1) {
                    report();
                } else if (membership && signum == SIGUSR2) {
                    membership->refresh();
                    std::cout << "reloaded\n";
                } else if (signum == SIGUSR2 || cfg.role == Role::forward) {
                    if (direct)
                        throw std::runtime_error("no configuration file in command-line mode");
                    auto next = load_config(argv[2]);
                    if (next.xdp != cfg.xdp || next.xdp_device != cfg.xdp_device)
                        throw std::runtime_error("xdp settings require restart");
                    if (next.kernel != cfg.kernel || next.kernel_headers != cfg.kernel_headers)
                        throw std::runtime_error("kernel settings require restart");
                    service->reconfigure(std::move(next));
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
        if (const int error = pthread_sigmask(SIG_SETMASK, &previous_mask, nullptr))
            throw std::system_error(error, std::generic_category(), "restore signal mask");
        std::cout << "ready\n";
        io.run();
        report();
    } catch (const std::exception& e) {
        std::cerr << "flayer: " << e.what() << '\n';
        return 1;
    }
}
