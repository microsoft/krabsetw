// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

// This example shows how to use a UserTrace to monitor the Microsoft-Windows-Security-Auditing
// events that populate the Security event log.
//
// This provider is a special case. Windows only delivers its events to the OS-owned
// 'EventLog-Security' session, so instead of starting our own session we attach to that
// one as a real-time consumer. (AutoLoggers configured with the undocumented
// EnableSecurityProvider value are also opted in, but only Antimalware-PPL processes may
// consume them; see https://www.originhq.com/research/securitytrace-etw-ppl).
//
// Who may attach is decided only by that session's security descriptor, which Windows reads
// when the session starts at boot from a value named after the session's GUID:
//   HKLM\SYSTEM\CurrentControlSet\Control\WMI\Security\0e66e20b-b802-ba6a-9272-31199d0ed295
// The GUID comes from the session's AutoLogger key, ...\Control\WMI\Autologger\EventLog-Security.
// If the value is absent, the default ETW descriptor applies and Administrators may attach.
// Windows 10 1511 to 1809 install images ship a value that grants only SYSTEM and the EventLog
// service; Windows 10 1903 and later images do not. Run as SYSTEM to work on every machine.

#include <iostream>
#include "..\..\krabs\krabs.hpp"
#include "examples.h"

void user_trace_005_security::start()
{
    krabs::user_trace trace(L"EventLog-Security");
    krabs::provider<> provider(L"Microsoft-Windows-Security-Auditing");

    // We can't change what this session collects. Windows refuses to stop it, so start()
    // attaches to it as is and skips enabling providers: these flags are ignored.
    provider.any((ULONGLONG)-1);

    // We receive only the events that the audit policy generates.
    // e.g. to enable event 4703 run -> auditpol /set /subcategory:"Token Right Adjusted Events"
    provider.add_on_event_callback([](const EVENT_RECORD &record, const krabs::trace_context &trace_context) {
        krabs::schema schema(record, trace_context.schema_locator);
        std::wcout << L"Event " << schema.event_id();
        std::wcout << L"(" << schema.event_name() << L") received." << std::endl;

        if (schema.event_id() == 4703) {  // "A user right was adjusted."
            krabs::parser parser(schema);
            std::wstring enabled_privilege_list = parser.parse<std::wstring>(L"EnabledPrivilegeList");
            std::wstring disabled_privilege_list = parser.parse<std::wstring>(L"DisabledPrivilegeList");

            std::wcout << L"\tEnabledPrivilegeList=" << enabled_privilege_list << std::endl;
            std::wcout << L"\tDisabledPrivilegeList=" << disabled_privilege_list << std::endl;
        }
    });

    trace.enable(provider);

    try
    {
        trace.start();
    }
    catch (const krabs::need_to_be_admin_failure &)
    {
        // Without elevation, start() itself is denied. When elevated, opening succeeds but
        // processing fails with ERROR_ACCESS_DENIED if the session's security descriptor
        // excludes this account (see above).
        std::wcout << L"Access denied: run elevated, or as SYSTEM where EventLog-Security requires it." << std::endl;
    }
}
