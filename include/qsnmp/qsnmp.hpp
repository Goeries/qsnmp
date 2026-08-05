// qsnmp — asynchronous SNMP Manager and Agent for Qt 6.
//
// Umbrella header. Include this to get the whole public API.
#pragma once

#include <qsnmp/agent.hpp>              // IWYU pragma: export
#include <qsnmp/crypto.hpp>             // IWYU pragma: export
#include <qsnmp/engineidentity.hpp>     // IWYU pragma: export
#include <qsnmp/error.hpp>              // IWYU pragma: export
#include <qsnmp/message.hpp>            // IWYU pragma: export
#include <qsnmp/oid.hpp>                // IWYU pragma: export
#include <qsnmp/session.hpp>            // IWYU pragma: export
#include <qsnmp/textualconventions.hpp> // IWYU pragma: export
#include <qsnmp/transport.hpp>          // IWYU pragma: export
#include <qsnmp/usm.hpp>                // IWYU pragma: export
#include <qsnmp/v3message.hpp>          // IWYU pragma: export
#include <qsnmp/value.hpp>              // IWYU pragma: export
#include <qsnmp/wire.hpp>               // IWYU pragma: export
#include <qsnmp/wire_v3.hpp>            // IWYU pragma: export

namespace qsnmp {

inline constexpr int version_major = 0;
inline constexpr int version_minor = 2;
inline constexpr int version_patch = 1;

} // namespace qsnmp
