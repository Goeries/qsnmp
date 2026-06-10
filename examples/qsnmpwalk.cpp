// qsnmpwalk — subtree walk built on qsnmp::QSnmpSession::walk().
//
//   qsnmpwalk -c public 192.0.2.1 1.3.6.1.2.1.1
//
// Demonstrates: walk() adapting its iteration verb to the session version
// (getNext on v1, getBulk on v2c — with --no-bulk to force getNext), the
// built-in subtree/endOfMibView termination and the non-increasing-OID
// loop guard, all of which the caller gets for free.
#include <QCommandLineParser>
#include <QCoreApplication>
#include <QHostInfo>

#include <cstdio>

#include <QtCoroutine/qtask.hpp>
#include <qsnmp/qsnmp.hpp>

using namespace qsnmp;

namespace {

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
    QCoreApplication::setApplicationName(QStringLiteral("qsnmpwalk"));

    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral("SNMP subtree walk — qsnmp example"));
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
        {QStringLiteral("max-repetitions"), QStringLiteral("GetBulk max-repetitions per iteration (v2c)."),
         QStringLiteral("n"), QStringLiteral("20")},
        {QStringLiteral("no-bulk"), QStringLiteral("Walk with getNext even on v2c (for broken GetBulk agents).")},
        {QStringLiteral("max-results"), QStringLiteral("Stop after this many varbinds (0 = whole subtree)."),
         QStringLiteral("n"), QStringLiteral("0")},
    });
    parser.addPositionalArgument(QStringLiteral("host"), QStringLiteral("Agent host (IP address or name)."));
    parser.addPositionalArgument(QStringLiteral("root"),
                                 QStringLiteral("Subtree root OID (default 1.3.6.1.2.1, mib-2)."),
                                 QStringLiteral("[root]"));
    parser.process(app);

    const QStringList args = parser.positionalArguments();
    if (args.isEmpty())
        parser.showHelp(1);

    Version version = Version::V2c;
    if (parser.value("version") == QLatin1String("1"))
        version = Version::V1;
    else if (parser.value("version") != QLatin1String("2c")) {
        std::fprintf(stderr, "qsnmpwalk: unsupported version '%s' (use 1 or 2c)\n",
                     qPrintable(parser.value("version")));
        return 1;
    }

    const auto address = resolve(args[0]);
    if (!address) {
        std::fprintf(stderr, "qsnmpwalk: cannot resolve '%s'\n", qPrintable(args[0]));
        return 1;
    }

    const QString rootArg = args.size() > 1 ? args[1] : QStringLiteral("1.3.6.1.2.1");
    const auto root = Oid::fromString(rootArg);
    // A walk root is a subtree PREFIX, not an object instance — "1" (walk
    // everything) is legitimate, so unlike qsnmpget we do not require
    // isValid() here, only that it parsed non-empty.
    if (!root || root->isEmpty()) {
        std::fprintf(stderr, "qsnmpwalk: invalid root OID '%s'\n", qPrintable(rootArg));
        return 1;
    }

    QSnmpSessionConfig config;
    config.target = {*address, static_cast<quint16>(parser.value("port").toUInt())};
    config.version = version;
    config.community = parser.value("community").toUtf8();
    config.retry = {std::chrono::milliseconds(parser.value("timeout").toInt()), parser.value("retries").toInt()};
    QSnmpSession session(config);

    QSnmpWalkOptions options;
    options.maxRepetitions = parser.value("max-repetitions").toInt();
    options.maxResults = parser.value("max-results").toLongLong();
    options.useGetBulk = !parser.isSet("no-bulk");

    const auto result = QtCoroutine::waitFor(session.walk(*root, options));
    if (!result) {
        std::fprintf(stderr, "qsnmpwalk: %s\n", qPrintable(result.error().text()));
        return result.error().kind() == QSnmpError::Kind::Transport ? 3 : 2;
    }

    for (const VarBind & vb : *result)
        std::printf("%s = %s\n", qPrintable(vb.oid.toString()), qPrintable(vb.value.toString()));
    std::fprintf(stderr, "qsnmpwalk: %lld object(s)\n", static_cast<long long>(result->size()));
    return 0;
}
