// Interop test fixtures: spawn pysnmp helper processes and talk to them.
//
// Python resolution (in order): QSNMP_INTEROP_PYTHON env var (set by the CI
// interop job), a local venv at tests/interop/.venv (create it with
//   python3 -m venv tests/interop/.venv
//   tests/interop/.venv/bin/pip install -r tests/interop/requirements.txt
// ), then "python3" from PATH. Tests QSKIP when no python with
// pysnmp/pyasn1 is available — visible as a skip, never silently green.
#pragma once

#include <QCoreApplication>
#include <QDeadlineTimer>
#include <QEventLoop>
#include <QFileInfo>
#include <QProcess>
#include <QString>
#include <QTimer>

namespace qsnmp_interop {

// Directory holding the python harness scripts (this header's directory at
// build time, exported by CMake as QSNMP_INTEROP_DIR).
inline QString scriptDir() {
    const QByteArray env = qgetenv("QSNMP_INTEROP_DIR");
    if (!env.isEmpty())
        return QString::fromLocal8Bit(env);
    return QStringLiteral(QSNMP_INTEROP_DIR);
}

inline QString pythonExecutable() {
    const QByteArray env = qgetenv("QSNMP_INTEROP_PYTHON");
    if (!env.isEmpty())
        return QString::fromLocal8Bit(env);
    // The conventional venv next to the harness scripts and their
    // requirements.txt (see the header comment for the two setup lines).
    const QString venv = scriptDir() + QStringLiteral("/.venv/bin/python");
    if (QFileInfo::exists(venv))
        return venv;
    return QStringLiteral("python3");
}

// Line-protocol wrapper around validate_ber.py: send a hex message, get
// "OK <hex>" or "FAIL <reason>" back.
class BerValidator {
public:
    bool start() {
        m_proc.setProcessChannelMode(QProcess::SeparateChannels);
        m_proc.start(pythonExecutable(), {QStringLiteral("-u"), scriptDir() + QStringLiteral("/validate_ber.py")});
        if (!m_proc.waitForStarted(10000))
            return false;
        return readLine(20000) == QByteArrayLiteral("VALIDATOR READY");
    }

    // Returns the full reply line ("OK <hex>" / "FAIL <reason>"), or empty on
    // transport trouble.
    QByteArray validate(const QByteArray & message, int timeoutMs = 15000) {
        m_proc.write(message.toHex() + '\n');
        return readLine(timeoutMs);
    }

    QString stderrText() {
        return QString::fromUtf8(m_proc.readAllStandardError());
    }

    ~BerValidator() {
        if (m_proc.state() != QProcess::NotRunning) {
            m_proc.write("QUIT\n");
            m_proc.closeWriteChannel();
            if (!m_proc.waitForFinished(3000))
                m_proc.kill();
        }
    }

private:
    QByteArray readLine(int timeoutMs) {
        QDeadlineTimer deadline(timeoutMs);
        while (!m_proc.canReadLine()) {
            if (m_proc.state() == QProcess::NotRunning || deadline.hasExpired())
                return {};
            m_proc.waitForReadyRead(qMax<int>(1, int(deadline.remainingTime())));
        }
        return m_proc.readLine().trimmed();
    }

    QProcess m_proc;
};

// Spawns responder.py (pysnmp CommandResponder agent) on an ephemeral
// loopback port; parses the "READY <host> <port>" line.
class PysnmpResponder {
public:
    explicit PysnmpResponder(QString community = QStringLiteral("public"))
        : m_community(std::move(community)) {}

    // Use a different responder fixture (e.g. responder_v3.py). Scripts other
    // than the default take no --community argument.
    void setScript(QString script) {
        m_script = std::move(script);
    }

    bool start(int timeoutSec = 600) {
        m_proc.setProcessChannelMode(QProcess::SeparateChannels);
        QStringList args{QStringLiteral("-u"), scriptDir() + QStringLiteral("/") + m_script,
                         QStringLiteral("--timeout"), QString::number(timeoutSec)};
        if (m_script == QStringLiteral("responder.py"))
            args << QStringLiteral("--community") << m_community;
        m_proc.start(pythonExecutable(), args);
        if (!m_proc.waitForStarted(10000))
            return false;
        QDeadlineTimer deadline(20000);
        while (!deadline.hasExpired()) {
            if (!m_proc.canReadLine()) {
                if (m_proc.state() == QProcess::NotRunning)
                    return false;
                m_proc.waitForReadyRead(qMax<int>(1, int(deadline.remainingTime())));
                continue;
            }
            const QList<QByteArray> parts = m_proc.readLine().trimmed().split(' ');
            if (parts.size() == 3 && parts[0] == "READY") {
                m_host = QString::fromLatin1(parts[1]);
                m_port = quint16(parts[2].toUInt());
                return m_port != 0;
            }
        }
        return false;
    }

    QString host() const {
        return m_host;
    }
    quint16 port() const {
        return m_port;
    }
    QString community() const {
        return m_community;
    }
    QString stderrText() {
        return QString::fromUtf8(m_proc.readAllStandardError());
    }

    ~PysnmpResponder() {
        if (m_proc.state() != QProcess::NotRunning) {
            m_proc.terminate();
            if (!m_proc.waitForFinished(3000))
                m_proc.kill();
        }
    }

private:
    QString m_community;
    QString m_script = QStringLiteral("responder.py");
    QString m_host;
    quint16 m_port = 0;
    QProcess m_proc;
};

// Spawns notif_receiver.py (pysnmp notification receiver); parses READY,
// then surfaces one "NOTIF ..." line per received notification.
class NotifReceiver {
public:
    bool start() {
        m_proc.setProcessChannelMode(QProcess::SeparateChannels);
        m_proc.start(pythonExecutable(), {QStringLiteral("-u"), scriptDir() + QStringLiteral("/notif_receiver.py"),
                                          QStringLiteral("--timeout"), QStringLiteral("600")});
        if (!m_proc.waitForStarted(10000))
            return false;
        const QByteArray line = nextLine(20000);
        const QList<QByteArray> parts = line.split(' ');
        if (parts.size() != 3 || parts[0] != "READY")
            return false;
        m_host = QString::fromLatin1(parts[1]);
        m_port = quint16(parts[2].toUInt());
        return m_port != 0;
    }

    QString host() const {
        return m_host;
    }
    quint16 port() const {
        return m_port;
    }

    // Next full line from the receiver (normally a NOTIF line), empty on
    // timeout or process exit.
    QByteArray nextLine(int timeoutMs = 15000) {
        QDeadlineTimer deadline(timeoutMs);
        while (!m_proc.canReadLine()) {
            if (m_proc.state() == QProcess::NotRunning || deadline.hasExpired())
                return {};
            m_proc.waitForReadyRead(qMax<int>(1, int(deadline.remainingTime())));
        }
        return m_proc.readLine().trimmed();
    }

    QString stderrText() {
        return QString::fromUtf8(m_proc.readAllStandardError());
    }

    ~NotifReceiver() {
        if (m_proc.state() != QProcess::NotRunning) {
            m_proc.terminate();
            if (!m_proc.waitForFinished(3000))
                m_proc.kill();
        }
    }

private:
    QString m_host;
    quint16 m_port = 0;
    QProcess m_proc;
};

struct CliResult {
    int exitCode = -1;
    QByteArray output; // stdout
    QByteArray errors; // stderr
};

// Runs a one-shot python helper (manager.py / send_notif.py) while KEEPING
// THE QT EVENT LOOP SPINNING, so an in-process QSnmpAgent / trap listener
// keeps serving concurrently. Returns exitCode -1 on timeout.
inline CliResult runPython(const QString & script, const QStringList & args, int timeoutMs = 30000) {
    QProcess proc;
    proc.setProcessChannelMode(QProcess::SeparateChannels);
    QEventLoop loop;
    QObject::connect(&proc, &QProcess::finished, &loop, &QEventLoop::quit);
    QTimer guard;
    guard.setSingleShot(true);
    QObject::connect(&guard, &QTimer::timeout, &loop, &QEventLoop::quit);
    guard.start(timeoutMs);
    proc.start(pythonExecutable(),
               QStringList{QStringLiteral("-u"), scriptDir() + QStringLiteral("/") + script} + args);
    loop.exec();
    CliResult result;
    if (proc.state() != QProcess::NotRunning) {
        proc.kill();
        proc.waitForFinished(2000);
        return result; // exitCode -1 = timeout
    }
    result.exitCode = proc.exitCode();
    result.output = proc.readAllStandardOutput();
    result.errors = proc.readAllStandardError();
    return result;
}

// True when the resolved python can import pysnmp+pyasn1; use with QSKIP.
inline bool pythonUsable() {
    QProcess probe;
    probe.start(pythonExecutable(), {QStringLiteral("-c"), QStringLiteral("import pysnmp, pyasn1")});
    return probe.waitForFinished(15000) && probe.exitCode() == 0;
}

} // namespace qsnmp_interop
