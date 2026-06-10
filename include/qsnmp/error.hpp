// qsnmp/error.hpp — the public error type.
//
// Wraps either a BER-level decode/encode failure (carrying the asn1 error
// code and absolute byte offset) or a semantic SNMP violation (version /
// PDU-type / value compatibility, found by Message::validate()).
#pragma once

#include <format>

#include <QtCore/QString>

#include <asn1/asn1.hpp>

namespace qsnmp {

class Error {
public:
    enum class Kind : quint8 {
        Ber,      // input is not (acceptable) BER, or a value cannot be encoded
        Semantic, // well-formed BER, but violates SNMP rules
    };

    Error() = default;

    static Error ber(const asn1::error & e) {
        Error err;
        err.kind_ = Kind::Ber;
        err.code_ = e.code;
        err.offset_ = static_cast<qsizetype>(e.offset);
        err.text_ = QString::fromStdString(std::format("{}", e));
        return err;
    }

    static Error semantic(QString text) {
        Error err;
        err.kind_ = Kind::Semantic;
        err.text_ = std::move(text);
        return err;
    }

    [[nodiscard]] Kind kind() const noexcept {
        return kind_;
    }
    // BER error details; berCode() is errc::ok and offset() is -1 for semantic errors.
    [[nodiscard]] asn1::errc berCode() const noexcept {
        return code_;
    }
    [[nodiscard]] qsizetype offset() const noexcept {
        return offset_;
    }
    [[nodiscard]] const QString & text() const noexcept {
        return text_;
    }

private:
    Kind kind_ = Kind::Semantic;
    asn1::errc code_ = asn1::errc::ok;
    qsizetype offset_ = -1;
    QString text_;
};

} // namespace qsnmp
