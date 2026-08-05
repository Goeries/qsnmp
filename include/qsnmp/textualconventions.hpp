// qsnmp/textualconventions.hpp — SNMPv2-TC decode helpers (RFC 2579).
//
// Pure functions over qsnmp::Value for the textual conventions that need
// real decoding (TruthValue, MacAddress, DateAndTime), plus the canonical
// colon-hex rendering. Config-driven decode layers call these instead of
// reimplementing the RFC rules. Each returns std::nullopt when the value
// does not match the convention's underlying type and ranges — a missing
// datum for the caller, never a guess.
#pragma once

#include <optional>

#include <QtCore/QDateTime>
#include <QtCore/QString>
#include <QtCore/QTimeZone>

#include <qsnmp/value.hpp>

namespace qsnmp::tc {

// RFC 2579 TruthValue: INTEGER { true(1), false(2) }. Anything else —
// other integer values included — is nullopt, not false.
[[nodiscard]] inline std::optional<bool> truthValue(const Value & v) {
    const auto i = v.integer();
    if (!i)
        return std::nullopt;
    if (*i == 1)
        return true;
    if (*i == 2)
        return false;
    return std::nullopt;
}

// RFC 2579 MacAddress: an OCTET STRING of exactly 6 octets, rendered
// "aa:bb:cc:dd:ee:ff".
[[nodiscard]] inline std::optional<QString> macAddress(const Value & v) {
    const auto b = v.octetString();
    if (!b || b->size() != 6)
        return std::nullopt;
    return detail::toColonHex(*b);
}

// RFC 2579 DateAndTime: an OCTET STRING of 8 octets (local time, zone
// unspecified on the wire — mapped to Qt::LocalTime) or 11 octets (the
// UTC offset preserved — see offsetFromUtc()). Field ranges are validated;
// the leap second (seconds = 60) normalizes to the following :00. Render
// ISO 8601 with QDateTime::toString(Qt::ISODate / Qt::ISODateWithMs).
[[nodiscard]] inline std::optional<QDateTime> dateAndTime(const Value & v) {
    const auto b = v.octetString();
    if (!b || (b->size() != 8 && b->size() != 11))
        return std::nullopt;
    const auto u = [&](qsizetype i) { return static_cast<int>(static_cast<quint8>(b->at(i))); };
    const int month = u(2), day = u(3), hour = u(4), minute = u(5), second = u(6), deci = u(7);
    if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 60 || deci > 9)
        return std::nullopt;
    const QDate date((u(0) << 8) | u(1), month, day);
    if (!date.isValid())
        return std::nullopt;
    const QTime time(hour, minute, second == 60 ? 59 : second, deci * 100);
    QDateTime dt;
    if (b->size() == 11) {
        const char direction = b->at(8);
        const int offsetHours = u(9), offsetMinutes = u(10);
        if ((direction != '+' && direction != '-') || offsetHours > 13 || offsetMinutes > 59)
            return std::nullopt;
        const int offset = (direction == '-' ? -1 : 1) * (offsetHours * 3600 + offsetMinutes * 60);
        dt = QDateTime(date, time, QTimeZone(offset));
    } else {
        dt = QDateTime(date, time);
    }
    if (second == 60)
        dt = dt.addSecs(1);
    return dt;
}

// The canonical colon-hex rendering ("aa:bb:0c") of an OctetString or
// Opaque — the "force hex even when it is valid UTF-8" projection.
[[nodiscard]] inline std::optional<QString> colonHex(const Value & v) {
    if (const auto b = v.octetString())
        return detail::toColonHex(*b);
    if (const auto b = v.opaque())
        return detail::toColonHex(*b);
    return std::nullopt;
}

} // namespace qsnmp::tc
