// qsnmp/engineidentity.hpp — authoritative SNMP engine identity and clock
// (RFC 3411 §5, RFC 3414 §2.2).
//
// The authoritative side of SNMPv3 timeliness needs exactly three pieces of
// state: a stable snmpEngineID (generated once, persisted), a monotonic
// snmpEngineBoots counter (persisted, incremented on every restart — the
// ONLY part of qsnmp that genuinely requires storage), and snmpEngineTime
// (seconds since the current boot, kept in memory). This class owns all
// three behind a pluggable load/save callback pair, so the agent engine and
// a future v3 trap receiver share one implementation.
//
// Single-thread-affine like the rest of qsnmp.
#pragma once

#include <expected>
#include <functional>
#include <limits>
#include <optional>
#include <utility>

#include <QtCore/QByteArray>
#include <QtCore/QElapsedTimer>
#include <QtCore/QFile>
#include <QtCore/QRandomGenerator>
#include <QtCore/QString>
#include <QtCore/QtEndian>

namespace qsnmp {

// The IANA enterprise number reserved for documentation/examples (RFC
// 5612). Real deployments should pass their own PEN.
inline constexpr quint32 examplePenNumber = 32473;

class QSnmpEngineIdentity {
public:
    struct State {
        QByteArray engineId;
        quint32 boots = 0;
    };

    // Storage callbacks. load() returns nullopt on first run; save() returns
    // false on failure (start() then fails — an engine that cannot persist
    // boots must not serve authenticated v3, RFC 3414 §2.2).
    using Load = std::function<std::optional<State>()>;
    using Save = std::function<bool(const State &)>;

    // Loads (or generates) the engine identity, increments and persists
    // snmpEngineBoots, and starts the engine clock.
    //
    // Generated engineIDs follow RFC 3411 §5: 4-octet enterprise number
    // with the high bit set, format octet 5 ("administratively assigned
    // octets"), 8 random octets from the system CSPRNG.
    [[nodiscard]] static std::expected<QSnmpEngineIdentity, QString>
    start(Load load, Save save, quint32 enterpriseNumber = examplePenNumber) {
        if (!load || !save)
            return std::unexpected(QStringLiteral("engine identity requires load and save callbacks"));

        State state;
        if (auto persisted = load(); persisted && !persisted->engineId.isEmpty()) {
            state = std::move(*persisted);
        } else {
            state.engineId = generateEngineId(enterpriseNumber);
            state.boots = 0;
        }
        if (state.engineId.size() < 5 || state.engineId.size() > 32)
            return std::unexpected(QStringLiteral("persisted engine ID has invalid length %1 (RFC 3411: 5..32)")
                                       .arg(state.engineId.size()));
        if (state.boots == std::numeric_limits<quint32>::max())
            return std::unexpected(
                QStringLiteral("snmpEngineBoots is saturated; the engine ID must be retired (RFC 3414 §2.2)"));
        ++state.boots; // every start() is a boot
        if (!save(state))
            return std::unexpected(QStringLiteral("could not persist snmpEngineBoots — refusing to start "
                                                  "(an unsaved boots counter breaks v3 replay protection)"));
        return QSnmpEngineIdentity(std::move(state), std::move(save));
    }

    // Ephemeral mode (agent's default when no persistence callbacks are
    // configured): a fresh random identity with boots = 1 per process.
    // Sound, not just lazy — identity and boots must persist TOGETHER or
    // not at all: a persisted engineId with a resetting boots counter
    // would reopen the RFC 3414 §2.2 replay window, while a fresh
    // identity per boot merely costs managers a rediscovery.
    [[nodiscard]] static QSnmpEngineIdentity ephemeral(quint32 enterpriseNumber = examplePenNumber) {
        return QSnmpEngineIdentity(State{generateEngineId(enterpriseNumber), 1}, {});
    }

    // File-backed convenience storage: a single text line
    // "<engineId-hex> <boots>".
    [[nodiscard]] static std::expected<QSnmpEngineIdentity, QString>
    startWithFile(const QString & path, quint32 enterpriseNumber = examplePenNumber) {
        auto load = [path]() -> std::optional<State> {
            QFile f(path);
            if (!f.open(QIODevice::ReadOnly | QIODevice::Text))
                return std::nullopt;
            const QList<QByteArray> fields = f.readLine().simplified().split(' ');
            if (fields.size() != 2)
                return std::nullopt;
            State s;
            s.engineId = QByteArray::fromHex(fields[0]);
            bool ok = false;
            s.boots = fields[1].toUInt(&ok);
            if (!ok || s.engineId.isEmpty())
                return std::nullopt;
            return s;
        };
        auto save = [path](const State & s) {
            QFile f(path);
            if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text))
                return false;
            const QByteArray line = s.engineId.toHex() + ' ' + QByteArray::number(s.boots) + '\n';
            return f.write(line) == line.size() && f.flush();
        };
        return start(std::move(load), std::move(save), enterpriseNumber);
    }

    [[nodiscard]] const QByteArray & engineId() const {
        return m_state.engineId;
    }

    [[nodiscard]] quint32 boots() const {
        return m_state.boots;
    }

    // Seconds since this boot (monotonic). If the clock would exceed the
    // RFC 3414 §2.2 ceiling of 2^31-1, boots increments and time restarts
    // (the prescribed rollover).
    [[nodiscard]] qint32 engineTime() {
        const qint64 elapsed = m_sinceBoot.elapsed() / 1000;
        if (elapsed > std::numeric_limits<qint32>::max()) {
            ++m_state.boots;
            if (m_save)
                m_save(m_state); // best effort; the engine keeps running
            m_sinceBoot.start();
            return 0;
        }
        return static_cast<qint32>(elapsed);
    }

    // RFC 3414 §3.2 step 7 (authoritative side): is the sender's view of
    // our clock inside the ±150 s window?
    [[nodiscard]] bool inTimeWindow(qint32 senderBoots, qint32 senderTime) {
        return senderBoots >= 0 && static_cast<quint32>(senderBoots) == m_state.boots &&
               std::abs(senderTime - engineTime()) <= 150;
    }

private:
    QSnmpEngineIdentity(State state, Save save)
        : m_state(std::move(state)),
          m_save(std::move(save)) {
        m_sinceBoot.start();
    }

    [[nodiscard]] static QByteArray generateEngineId(quint32 enterpriseNumber) {
        QByteArray id(5 + 8, Qt::Uninitialized);
        qToBigEndian<quint32>(enterpriseNumber | 0x80000000U, id.data());
        id[4] = char(5); // format: administratively assigned octets
        quint32 words[2];
        QRandomGenerator::system()->fillRange(words);
        std::memcpy(id.data() + 5, words, 8);
        return id;
    }

    State m_state;
    Save m_save;
    QElapsedTimer m_sinceBoot;
};

} // namespace qsnmp
