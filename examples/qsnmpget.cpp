// qsnmpget — a minimal snmpget-style CLI built on qsnmp::QSnmpSession.
//
//   qsnmpget -c public -v 2c 192.0.2.1 1.3.6.1.2.1.1.1.0 1.3.6.1.2.1.1.3.0
//
// Demonstrates: session configuration, the get() verb, the synchronous
// QtCoroutine::waitFor bridge (CLI tools block; GUI code would co_await or
// use QTask's .then()), and typed-error reporting with distinct exit codes.
#include <QCommandLineParser>
#include <QCoreApplication>
#include <QHostInfo>

#include <cstdio>

#include <QtCoroutine/qtask.hpp>
#include <qsnmp/qsnmp.hpp>

using namespace qsnmp;

namespace {

// IP literal, else a blocking DNS lookup (fine for a CLI; async consumers
// would use QHostInfo::lookupHost + co_await).
std::optional<QHostAddress> resolve(const QString & host) {
    QHostAddress direct;
    if (direct.setAddress(host))
        return direct;
    const QHostInfo info = QHostInfo::fromName(host);
    for (const QHostAddress & a : info.addresses())
        if (a.protocol() == QAbstractSocket::IPv4Protocol)
            return a;
    if (!info.addresses().isEmpty())
        return info.addresses().first();
    return std::nullopt;
}

} // namespace

int main(int argc, char ** argv) {
    const QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("qsnmpget"));

    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral("SNMP GET — qsnmp example"));
    parser.addHelpOption();
    parser.addOptions({
        {{"v", "version"}, QStringLiteral("SNMP version: 1 or 2c."), QStringLiteral("version"), QStringLiteral("2c")},
        {{"c", "community"},
         QStringLiteral("Community string."),
         QStringLiteral("community"),
         QStringLiteral("public")},
        {{"p", "port"}, QStringLiteral("Agent UDP port."), QStringLiteral("port"), QStringLiteral("161")},
        {{"t", "timeout"},
         QStringLiteral("Per-attempt timeout in milliseconds."),
         QStringLiteral("ms"),
         QStringLiteral("1000")},
        {{"r", "retries"},
         QStringLiteral("Retransmissions after the first attempt."),
         QStringLiteral("n"),
         QStringLiteral("3")},
    });
    parser.addPositionalArgument(QStringLiteral("host"), QStringLiteral("Agent host (IP address or name)."));
    parser.addPositionalArgument(QStringLiteral("oid"), QStringLiteral("Object identifier(s), dotted form."),
                                 QStringLiteral("oid..."));
    parser.process(app);

    const QStringList args = parser.positionalArguments();
    if (args.size() < 2)
        parser.showHelp(1);

    Version version = Version::V2c;
    if (parser.value("version") == QLatin1String("1"))
        version = Version::V1;
    else if (parser.value("version") != QLatin1String("2c")) {
        std::fprintf(stderr, "qsnmpget: unsupported version '%s' (use 1 or 2c)\n", qPrintable(parser.value("version")));
        return 1;
    }

    const auto address = resolve(args[0]);
    if (!address) {
        std::fprintf(stderr, "qsnmpget: cannot resolve '%s'\n", qPrintable(args[0]));
        return 1;
    }

    QList<Oid> oids;
    for (qsizetype i = 1; i < args.size(); ++i) {
        auto oid = Oid::fromString(args[i]);
        if (!oid || !oid->isValid()) {
            std::fprintf(stderr, "qsnmpget: invalid OID '%s'\n", qPrintable(args[i]));
            return 1;
        }
        oids.append(std::move(*oid));
    }

    QSnmpSessionConfig config;
    config.target = {*address, static_cast<quint16>(parser.value("port").toUInt())};
    config.version = version;
    config.community = parser.value("community").toUtf8();
    config.retry = {std::chrono::milliseconds(parser.value("timeout").toInt()), parser.value("retries").toInt()};
    QSnmpSession session(config);

    // The synchronous bridge: spins the event loop until the task settles.
    const auto result = QtCoroutine::waitFor(session.get(oids));
    if (!result) {
        // v2c per-varbind exceptions (noSuchObject & co.) are NOT errors —
        // they arrive as values below. This branch is transport failures,
        // agent error-status, and malformed responses.
        std::fprintf(stderr, "qsnmpget: %s\n", qPrintable(result.error().text()));
        return result.error().kind() == QSnmpError::Kind::Transport ? 3 : 2;
    }

    for (const VarBind & vb : *result)
        std::printf("%s = %s\n", qPrintable(vb.oid.toString()), qPrintable(vb.value.toString()));
    return 0;
}
