// Interop test fixtures: spawn pysnmp helper processes and talk to them.
//
// Python resolution (in order): QSNMP_INTEROP_PYTHON env var (set by the CI
// interop job), the development venv at /tmp/qsnmp-research/venv/bin/python,
// then "python3" from PATH. Tests QSKIP when no python with pysnmp/pyasn1 is
// available — visible as a skip, never silently green.
#pragma once

#include <QCoreApplication>
#include <QDeadlineTimer>
#include <QFileInfo>
#include <QProcess>
#include <QString>

namespace qsnmp_interop {

inline QString pythonExecutable() {
    const QByteArray env = qgetenv("QSNMP_INTEROP_PYTHON");
    if (!env.isEmpty())
        return QString::fromLocal8Bit(env);
    const QString venv = QStringLiteral("/tmp/qsnmp-research/venv/bin/python");
    if (QFileInfo::exists(venv))
        return venv;
    return QStringLiteral("python3");
}

// Directory holding the python harness scripts (this header's directory at
// build time, exported by CMake as QSNMP_INTEROP_DIR).
inline QString scriptDir() {
    const QByteArray env = qgetenv("QSNMP_INTEROP_DIR");
    if (!env.isEmpty())
        return QString::fromLocal8Bit(env);
    return QStringLiteral(QSNMP_INTEROP_DIR);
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

    bool start(int timeoutSec = 600) {
        m_proc.setProcessChannelMode(QProcess::SeparateChannels);
        m_proc.start(pythonExecutable(), {QStringLiteral("-u"), scriptDir() + QStringLiteral("/responder.py"),
                                          QStringLiteral("--community"), m_community, QStringLiteral("--timeout"),
                                          QString::number(timeoutSec)});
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
    QString m_host;
    quint16 m_port = 0;
    QProcess m_proc;
};

// True when the resolved python can import pysnmp+pyasn1; use with QSKIP.
inline bool pythonUsable() {
    QProcess probe;
    probe.start(pythonExecutable(), {QStringLiteral("-c"), QStringLiteral("import pysnmp, pyasn1")});
    return probe.waitForFinished(15000) && probe.exitCode() == 0;
}

} // namespace qsnmp_interop
