// qsnmpagentd — a small SNMP agent daemon built on qsnmp::QSnmpAgent.
//
//   qsnmpagentd -p 10161 -c public -w private
//   snmpget  -v2c -c public  localhost:10161 1.3.6.1.2.1.1.1.0
//   snmpwalk -v2c -c public  localhost:10161 1.3.6.1.4.1.4242
//   snmpset  -v2c -c private localhost:10161 1.3.6.1.4.1.4242.1.2.0 i 42
//
// Demonstrates: agent configuration with separate read/write communities,
// the MIB-II system group convenience, every registry value source (static,
// writable static, callback, coroutine-backed), a two-phase WriteHandler
// with a precise SNMP error verdict, the authentication-failure hook, trap
// emission (v1 and v2c from the same call), and clean shutdown with stats.
#include <QCommandLineParser>
#include <QCoreApplication>
#include <QTimer>

#include <csignal>
#include <cstdio>

#include <QtCoroutine/qtask.hpp>
#include <QtCoroutine/qtcoroutine.hpp>
#include <qsnmp/qsnmp.hpp>

using namespace qsnmp;
using namespace std::chrono_literals;

namespace {

Oid oid(const char * dotted) {
    return *Oid::fromString(std::string_view(dotted)); // literals below are valid
}

// SIGINT/SIGTERM -> flag -> polled by a QTimer (signal handlers must not
// touch the event loop directly).
volatile std::sig_atomic_t g_shutdown = 0;

void onSignal(int) {
    g_shutdown = 1;
}

} // namespace

int main(int argc, char ** argv) {
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("qsnmpagentd"));

    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral("SNMP agent daemon — qsnmp example"));
    parser.addHelpOption();
    parser.addOptions({
        {{"p", "port"},
         QStringLiteral("UDP port to serve (161 needs privileges; default is not)."),
         QStringLiteral("port"),
         QStringLiteral("10161")},
        {{"c", "community"},
         QStringLiteral("Read community."),
         QStringLiteral("community"),
         QStringLiteral("public")},
        {{"w", "write-community"},
         QStringLiteral("Write community (omit for a read-only agent)."),
         QStringLiteral("community")},
        {QStringLiteral("trap-target"),
         QStringLiteral("host:port to notify with coldStart on startup (e.g. 127.0.0.1:10162)."),
         QStringLiteral("endpoint")},
        {QStringLiteral("trap-version"),
         QStringLiteral("Notification version: 1 or 2c."),
         QStringLiteral("version"),
         QStringLiteral("2c")},
    });
    parser.process(app);

    // --- configuration ----------------------------------------------------
    QSnmpAgentConfig config;
    config.port = static_cast<quint16>(parser.value("port").toUInt());
    config.readCommunities = {parser.value("community").toUtf8()};
    if (parser.isSet("write-community"))
        config.writeCommunities = {parser.value("write-community").toUtf8()};

    QSnmpAgent agent(std::move(config));

    // --- the standard system group (sysDescr ... sysLocation, RFC 3418) ----
    QSnmpSystemGroup sys;
    sys.descr = "qsnmpagentd example agent";
    sys.objectId = oid("1.3.6.1.4.1.4242"); // use YOUR enterprise arc
    sys.contact = "admin@example.org";      // sysContact/sysName/sysLocation
    sys.name = "qsnmp-example";             // are registered read-WRITE
    sys.location = "the README";
    agent.enableSystemGroup(sys);

    // --- one of each registry value source ---------------------------------

    // Static read-only value.
    agent.mib().insert(oid("1.3.6.1.4.1.4242.1.1.0"), Value::octetString(QByteArrayLiteral("a static value")));

    // Writable static value: Set replaces it (type-checked: wrongType unless
    // the new value is an Integer too); reads return the current value.
    agent.mib().insertWritable(oid("1.3.6.1.4.1.4242.1.2.0"), Value::integer(7));

    // Callback-backed value, computed per request on the agent's thread.
    quint64 served = 0;
    agent.mib().insert(oid("1.3.6.1.4.1.4242.1.3.0"),
                       QSnmpMibRegistry::SyncReader([&served] { return Value::counter64(++served); }));

    // Coroutine-backed value: the serve loop suspends while this runs, so a
    // slow source (hardware register, subprocess, another protocol) never
    // blocks the thread. Concurrent requests wait in the listener's queue.
    agent.mib().insert(oid("1.3.6.1.4.1.4242.1.4.0"),
                       QSnmpMibRegistry::AsyncReader([]() -> QtCoroutine::QTask<Value> {
                           co_await QtCoroutine::sleep(5ms); // pretend this is slow I/O
                           co_return Value::gauge32(42);
                       }));

    // Writable value with a full two-phase handler (RFC 3416 §4.2.5): the
    // engine pre-checks the type, test() gives the precise SNMP verdict,
    // commit() applies, undo() restores if a LATER binding's commit fails.
    qint32 level = 50;
    qint32 previousLevel = level;
    QSnmpMibRegistry::WriteHandler handler;
    handler.expectedType = Value::Type::Integer;
    handler.test = [](const Value & v) -> std::expected<void, ErrorStatus> {
        if (*v.integer() < 0 || *v.integer() > 100)
            return std::unexpected(ErrorStatus::WrongValue); // snmpset replies "wrongValue"
        return {};
    };
    handler.commit = [&](const Value & v) {
        previousLevel = level;
        level = *v.integer();
        return true;
    };
    handler.undo = [&] {
        level = previousLevel;
        return true;
    };
    agent.mib().insert(oid("1.3.6.1.4.1.4242.1.5.0"),
                       QSnmpMibRegistry::SyncReader([&level] { return Value::integer(level); }), handler);

    // --- observability ------------------------------------------------------
    agent.setAuthenticationFailureHandler([](const Endpoint & from, const QByteArray & community) {
        std::fprintf(stderr, "auth failure from %s (community '%s')\n", qPrintable(from.toString()),
                     community.constData());
    });

    // --- run ----------------------------------------------------------------
    if (const auto started = agent.start(); !started) {
        std::fprintf(stderr, "qsnmpagentd: %s\n", qPrintable(started.error()));
        return 1;
    }
    std::printf("qsnmpagentd: serving on UDP %u (read '%s'%s) — Ctrl-C to stop\n", agent.localPort(),
                qPrintable(parser.value("community")),
                parser.isSet("write-community") ? ", writes enabled" : ", read-only");

    // Optional startup notification — one call serves both versions: v2c
    // targets get an SNMPv2-Trap, v1 targets the RFC 3584-translated Trap-PDU.
    if (parser.isSet("trap-target")) {
        const QStringList hostPort = parser.value("trap-target").split(u':');
        const auto version = versionFromString(parser.value("trap-version")).value_or(Version::V2c);
        const QSnmpTrapTarget target{
            {QHostAddress(hostPort.value(0)), static_cast<quint16>(hostPort.value(1).toUInt())},
            parser.value("community").toUtf8(),
            version};
        const auto sent = agent.sendTrap(target, oid("1.3.6.1.6.3.1.1.5.1")); // coldStart
        if (!sent)
            std::fprintf(stderr, "qsnmpagentd: coldStart trap failed: %s\n", qPrintable(sent.error().detail));
    }

    // Ctrl-C: ask the serve loop to stop, let it settle, then report.
    std::signal(SIGINT, onSignal);
    std::signal(SIGTERM, onSignal);
    QTimer poller;
    QObject::connect(&poller, &QTimer::timeout, &app, [&] {
        if (g_shutdown == 0)
            return;
        agent.stop();
        if (!agent.isRunning())
            QCoreApplication::quit();
    });
    poller.start(200);

    const int rc = QCoreApplication::exec();
    const QSnmpAgentStats & stats = agent.stats();
    std::printf("qsnmpagentd: served %llu of %llu datagrams (%llu dropped, %llu auth failures, %llu traps)\n",
                static_cast<unsigned long long>(stats.responded), static_cast<unsigned long long>(stats.received),
                static_cast<unsigned long long>(stats.silentDrops),
                static_cast<unsigned long long>(stats.authenticationFailures),
                static_cast<unsigned long long>(stats.trapsSent));
    return rc;
}
