// qsnmp/value.hpp — the public, fully-owning SNMP value type.
//
// One Value holds any ObjectSyntax alternative (RFC 3416 §3 / RFC 2578 §7.1)
// or one of the three v2c exception markers (RFC 3416 §4.2.1). Unlike the
// wire layer it owns all of its data — converting from a decoded wire value
// deep-copies out of the datagram buffer.
//
// Construction goes through named factories (Value::counter32(7) etc.)
// because several SNMP types share a C++ representation and an implicit
// constructor could not tell them apart. Getters return std::nullopt on a
// type mismatch.
#pragma once

#include <array>
#include <cstddef>
#include <expected>
#include <limits>
#include <optional>
#include <utility>
#include <variant>

#include <QtCore/QByteArray>
#include <QtCore/QByteArrayView>
#include <QtCore/QJsonValue>
#include <QtCore/QString>
#include <QtNetwork/QHostAddress>

#include <qsnmp/error.hpp>
#include <qsnmp/oid.hpp>
#include <qsnmp/wire.hpp>

namespace qsnmp {

namespace detail {

inline QByteArray toByteArray(const asn1::bytes & b) {
    const auto s = b.span();
    return QByteArray(reinterpret_cast<const char *>(s.data()), static_cast<qsizetype>(s.size()));
}

template<class... Ts>
struct overloaded : Ts... {
    using Ts::operator()...;
};

// Lowercase colon-separated hex pairs ("aa:bb:0c") — the canonical
// rendering of non-textual octets in Value::toJson and tc::colonHex.
inline QString toColonHex(QByteArrayView bytes) {
    static constexpr char16_t digits[] = u"0123456789abcdef";
    QString out;
    if (bytes.isEmpty())
        return out;
    out.reserve(bytes.size() * 3 - 1);
    for (qsizetype i = 0; i < bytes.size(); ++i) {
        if (i)
            out.append(u':');
        const auto b = static_cast<quint8>(bytes[i]);
        out.append(QChar(digits[b >> 4]));
        out.append(QChar(digits[b & 0xF]));
    }
    return out;
}

} // namespace detail

class Value {
public:
    enum class Type : quint8 {
        Null,
        Integer, // SMIv2 Integer32
        OctetString,
        Oid,
        IpAddress,
        Counter32,
        Gauge32, // == Unsigned32, same wire tag
        TimeTicks,
        Opaque,
        Counter64,
        NoSuchObject,   // v2c exception
        NoSuchInstance, // v2c exception
        EndOfMibView,   // v2c exception
    };

    Value() = default; // Null

    // --- factories --------------------------------------------------------- //

    static Value null() {
        return {};
    }
    static Value integer(qint32 v) {
        return Value(Type::Integer, v);
    }
    static Value octetString(QByteArray v) {
        return Value(Type::OctetString, std::move(v));
    }
    static Value octetString(QStringView text) {
        return octetString(text.toUtf8());
    }
    static Value oid(class Oid v) {
        return Value(Type::Oid, std::move(v));
    }
    static Value ipAddress(const QHostAddress & v) {
        return Value(Type::IpAddress, v);
    }
    static Value counter32(quint32 v) {
        return Value(Type::Counter32, v);
    }
    static Value gauge32(quint32 v) {
        return Value(Type::Gauge32, v);
    }
    static Value unsigned32(quint32 v) {
        return gauge32(v);
    }
    static Value timeTicks(quint32 v) {
        return Value(Type::TimeTicks, v);
    }
    static Value opaque(QByteArray v) {
        return Value(Type::Opaque, std::move(v));
    }
    static Value counter64(quint64 v) {
        return Value(Type::Counter64, v);
    }
    static Value noSuchObject() {
        return Value(Type::NoSuchObject, std::monostate{});
    }
    static Value noSuchInstance() {
        return Value(Type::NoSuchInstance, std::monostate{});
    }
    static Value endOfMibView() {
        return Value(Type::EndOfMibView, std::monostate{});
    }

    // --- inspection ---------------------------------------------------------- //

    [[nodiscard]] Type type() const noexcept {
        return type_;
    }
    [[nodiscard]] bool isNull() const noexcept {
        return type_ == Type::Null;
    }
    [[nodiscard]] bool isException() const noexcept {
        return type_ == Type::NoSuchObject || type_ == Type::NoSuchInstance || type_ == Type::EndOfMibView;
    }

    [[nodiscard]] std::optional<qint32> integer() const {
        return get<qint32>(Type::Integer);
    }
    [[nodiscard]] std::optional<QByteArray> octetString() const {
        return get<QByteArray>(Type::OctetString);
    }
    [[nodiscard]] std::optional<class Oid> oid() const {
        return get<class Oid>(Type::Oid);
    }
    [[nodiscard]] std::optional<QHostAddress> ipAddress() const {
        return get<QHostAddress>(Type::IpAddress);
    }
    [[nodiscard]] std::optional<quint32> counter32() const {
        return get<quint32>(Type::Counter32);
    }
    [[nodiscard]] std::optional<quint32> gauge32() const {
        return get<quint32>(Type::Gauge32);
    }
    [[nodiscard]] std::optional<quint32> unsigned32() const {
        return gauge32();
    }
    [[nodiscard]] std::optional<quint32> timeTicks() const {
        return get<quint32>(Type::TimeTicks);
    }
    [[nodiscard]] std::optional<QByteArray> opaque() const {
        return get<QByteArray>(Type::Opaque);
    }
    [[nodiscard]] std::optional<quint64> counter64() const {
        return get<quint64>(Type::Counter64);
    }

    // Human-readable rendering of any alternative (for logs and debugging).
    [[nodiscard]] QString toString() const {
        switch (type_) {
        case Type::Null:
            return QStringLiteral("null");
        case Type::Integer:
            return QString::number(std::get<qint32>(data_));
        case Type::OctetString:
        case Type::Opaque: {
            const auto & b = std::get<QByteArray>(data_);
            const bool printable = std::all_of(b.begin(), b.end(), [](char c) { return c >= 0x20 && c < 0x7f; });
            if (type_ == Type::OctetString && printable)
                return QString::fromLatin1(b);
            return QStringLiteral("0x") + QString::fromLatin1(b.toHex());
        }
        case Type::Oid:
            return std::get<class Oid>(data_).toString();
        case Type::IpAddress:
            return std::get<QHostAddress>(data_).toString();
        case Type::Counter32:
        case Type::Gauge32:
        case Type::TimeTicks:
            return QString::number(std::get<quint32>(data_));
        case Type::Counter64:
            return QString::number(std::get<quint64>(data_));
        case Type::NoSuchObject:
            return QStringLiteral("noSuchObject");
        case Type::NoSuchInstance:
            return QStringLiteral("noSuchInstance");
        case Type::EndOfMibView:
            return QStringLiteral("endOfMibView");
        }
        Q_UNREACHABLE();
    }

    // Canonical JSON projection — the decode rules live beside the type
    // system so every downstream consumer agrees on one mapping:
    //   Integer / Counter32 / Gauge32 / TimeTicks -> number (TimeTicks
    //     stays raw centiseconds; presentation owns duration formatting)
    //   Counter64 -> number, qint64-exact in Qt JSON; above 2^63-1 (half-
    //     wrapped counters) a decimal string — a documented edge
    //   OctetString -> string: UTF-8 when valid, else colon-hex "aa:bb:0c"
    //   Oid -> dotted-decimal string; IpAddress -> dotted-quad string
    //   Opaque -> colon-hex string, always
    //   Null / v2c exceptions -> nullopt: a missing datum, not JSON null
    [[nodiscard]] std::optional<QJsonValue> toJson() const {
        switch (type_) {
        case Type::Null:
        case Type::NoSuchObject:
        case Type::NoSuchInstance:
        case Type::EndOfMibView:
            return std::nullopt;
        case Type::Integer:
            return QJsonValue(std::get<qint32>(data_));
        case Type::Counter32:
        case Type::Gauge32:
        case Type::TimeTicks:
            return QJsonValue(static_cast<qint64>(std::get<quint32>(data_)));
        case Type::Counter64: {
            const quint64 v = std::get<quint64>(data_);
            if (v <= static_cast<quint64>(std::numeric_limits<qint64>::max()))
                return QJsonValue(static_cast<qint64>(v));
            return QJsonValue(QString::number(v));
        }
        case Type::OctetString: {
            const QByteArray & b = std::get<QByteArray>(data_);
            if (b.isValidUtf8())
                return QJsonValue(QString::fromUtf8(b));
            return QJsonValue(detail::toColonHex(b));
        }
        case Type::Opaque:
            return QJsonValue(detail::toColonHex(std::get<QByteArray>(data_)));
        case Type::Oid:
            return QJsonValue(std::get<class Oid>(data_).toString());
        case Type::IpAddress:
            return QJsonValue(std::get<QHostAddress>(data_).toString());
        }
        Q_UNREACHABLE();
    }

    friend bool operator==(const Value &, const Value &) = default;

    // --- wire bridging ----------------------------------------------------------//

    // Deep-copies all data out of the (possibly borrowed) wire value. Fails
    // only on values BER cannot constrain but SNMP does: an IpAddress whose
    // OCTET STRING is not exactly 4 octets (RFC 2578 §7.1.5).
    static std::expected<Value, Error> fromWire(const wire::value & w) {
        using R = std::expected<Value, Error>;
        return std::visit(detail::overloaded{
                              [](asn1::null_t) -> R { return Value(); },
                              [](std::int32_t v) -> R { return integer(v); },
                              [](const asn1::bytes & b) -> R { return octetString(detail::toByteArray(b)); },
                              [](const asn1::oid & o) -> R { return oid(Oid::fromWire(o)); },
                              [](const wire::ip_address & ip) -> R {
                                  const auto s = ip.value.span();
                                  if (s.size() != 4)
                                      return std::unexpected(Error::semantic(
                                          QStringLiteral("IpAddress must be exactly 4 octets (RFC 2578 §7.1.5), got %1")
                                              .arg(s.size())));
                                  const auto v4 =
                                      (std::to_integer<quint32>(s[0]) << 24) | (std::to_integer<quint32>(s[1]) << 16) |
                                      (std::to_integer<quint32>(s[2]) << 8) | std::to_integer<quint32>(s[3]);
                                  return ipAddress(QHostAddress(v4));
                              },
                              [](const wire::counter32 & c) -> R { return counter32(c.value); },
                              [](const wire::gauge32 & g) -> R { return gauge32(g.value); },
                              [](const wire::time_ticks & t) -> R { return timeTicks(t.value); },
                              [](const wire::opaque & o) -> R { return opaque(detail::toByteArray(o.value)); },
                              [](const wire::counter64 & c) -> R { return counter64(c.value); },
                              [](wire::no_such_object) -> R { return noSuchObject(); },
                              [](wire::no_such_instance) -> R { return noSuchInstance(); },
                              [](wire::end_of_mib_view) -> R { return endOfMibView(); },
                          },
                          w);
    }

    // The returned wire value VIEWS this Value's buffers (OctetString /
    // Opaque) — keep *this alive until encoding finishes. IpAddress must be
    // IPv4 (or v4-mapped IPv6); Message::validate() checks that before
    // encode, a non-IPv4 address here encodes as 0.0.0.0.
    [[nodiscard]] wire::value toWire() const {
        switch (type_) {
        case Type::Null:
            return asn1::null;
        case Type::Integer:
            return std::get<qint32>(data_);
        case Type::OctetString:
            return asn1::bytes::view(asn1::buffer_view(std::get<QByteArray>(data_)));
        case Type::Oid:
            return std::get<class Oid>(data_).toWire();
        case Type::IpAddress: {
            const quint32 v4 = std::get<QHostAddress>(data_).toIPv4Address();
            const std::array<unsigned char, 4> a{static_cast<unsigned char>(v4 >> 24),
                                                 static_cast<unsigned char>(v4 >> 16),
                                                 static_cast<unsigned char>(v4 >> 8), static_cast<unsigned char>(v4)};
            return wire::ip_address{asn1::bytes::copy(asn1::buffer_view(a))};
        }
        case Type::Counter32:
            return wire::counter32{std::get<quint32>(data_)};
        case Type::Gauge32:
            return wire::gauge32{std::get<quint32>(data_)};
        case Type::TimeTicks:
            return wire::time_ticks{std::get<quint32>(data_)};
        case Type::Opaque:
            return wire::opaque{asn1::bytes::view(asn1::buffer_view(std::get<QByteArray>(data_)))};
        case Type::Counter64:
            return wire::counter64{std::get<quint64>(data_)};
        case Type::NoSuchObject:
            return wire::no_such_object{};
        case Type::NoSuchInstance:
            return wire::no_such_instance{};
        case Type::EndOfMibView:
            return wire::end_of_mib_view{};
        }
        Q_UNREACHABLE();
    }

private:
    using Storage = std::variant<std::monostate, qint32, quint32, quint64, QByteArray, class Oid, QHostAddress>;

    template<class T>
    Value(Type t, T && data)
        : type_(t),
          data_(std::forward<T>(data)) {}

    template<class T>
    [[nodiscard]] std::optional<T> get(Type t) const {
        if (type_ != t)
            return std::nullopt;
        return std::get<T>(data_);
    }

    Type type_ = Type::Null;
    Storage data_;
};

} // namespace qsnmp
