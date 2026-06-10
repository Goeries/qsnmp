// qsnmptrapd — trap/inform receiver built on qsnmp::QSnmpTrapListener.
//
//   qsnmptrapd -p 10162          # unprivileged port for experiments
//   qsnmptrapd                   # port 162 (needs CAP_NET_BIND_SERVICE)
//
// Demonstrates: the coroutine pull loop (co_await next()), normalized
// QSnmpNotification fields across v1 traps / v2c traps / informs, and the
// automatic inform acknowledgment (RFC 3416 §4.2.7) that has already
// happened by the time a notification is surfaced.
//
// The loop runs until the process is terminated; production code would
// hook SIGINT/SIGTERM (e.g. the self-pipe pattern) and request_stop() the
// token so next() winds down cleanly before the listener is destroyed.
#include <QCommandLineParser>
#include <QCoreApplication>

#include <cstdio>

#include <QtCoroutine/qtask.hpp>
#include <qsnmp/qsnmp.hpp>

using namespace qsnmp;

namespace {

QtCoroutine::QTask<void> serve(QSnmpTrapListener & traps, std::stop_token st) {
    for (;;) {
        auto n = co_await traps.next(st);
        if (!n) // cancelled or listener destroyed
            co_return;

        std::printf("%s from %s  v%s  community=%s  uptime=%u.%02us\n", n->isInform ? "INFORM (acked)" : "TRAP",
                    qPrintable(n->source.toString()), n->version == Version::V1 ? "1" : "2c", n->community.constData(),
                    n->sysUpTime / 100, n->sysUpTime % 100);
        std::printf("  trapOid: %s\n", qPrintable(n->trapOid.toString()));
        if (n->v1)
            std::printf("  v1: enterprise=%s agent=%s generic=%d specific=%d\n",
                        qPrintable(n->v1->enterprise.toString()), qPrintable(n->v1->agentAddr.toString()),
                        static_cast<int>(n->v1->genericTrap), n->v1->specificTrap);
        for (const VarBind & vb : n->varbinds)
            std::printf("  %s = %s\n", qPrintable(vb.oid.toString()), qPrintable(vb.value.toString()));
        std::fflush(stdout);
    }
}

} // namespace

int main(int argc, char ** argv) {
    const QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("qsnmptrapd"));

    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral("SNMP trap/inform receiver — qsnmp example"));
    parser.addHelpOption();
    parser.addOptions({
        {{"p", "port"}, QStringLiteral("UDP port to listen on."), QStringLiteral("port"), QStringLiteral("162")},
        {{"a", "address"},
         QStringLiteral("Local address to bind."),
         QStringLiteral("address"),
         QStringLiteral("0.0.0.0")},
    });
    parser.process(app);

    QHostAddress bindAddress;
    if (!bindAddress.setAddress(parser.value("address"))) {
        std::fprintf(stderr, "qsnmptrapd: invalid bind address '%s'\n", qPrintable(parser.value("address")));
        return 1;
    }

    QSnmpTrapListener traps;
    // Flood protection: bound queue, oldest dropped, observable.
    traps.listener().setBufferLimit(256);

    const auto started = traps.start(bindAddress, static_cast<quint16>(parser.value("port").toUInt()));
    if (!started) {
        std::fprintf(stderr, "qsnmptrapd: bind failed: %s (ports < 1024 need elevated privileges)\n",
                     qPrintable(started.error()));
        return 1;
    }
    std::fprintf(stderr, "qsnmptrapd: listening on %s:%u\n", qPrintable(traps.listener().localAddress().toString()),
                 traps.localPort());

    std::stop_source stop;
    auto task = serve(traps, stop.get_token());
    task.onError([](std::exception_ptr) {
        std::fprintf(stderr, "qsnmptrapd: unexpected error\n");
        QCoreApplication::exit(2);
    });
    return QCoreApplication::exec();
}
