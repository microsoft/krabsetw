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

using System;
using Microsoft.O365.Security.ETW;

namespace ManagedExamples
{
    public static class UserTrace005_Security
    {
        public static void Start()
        {
            var trace = new UserTrace("EventLog-Security");
            var provider = new Provider("Microsoft-Windows-Security-Auditing");

            // We can't change what this session collects. Windows refuses to stop it, so Start()
            // attaches to it as is and skips enabling providers: these flags are ignored.
            provider.Any = Provider.AllBitsSet;

            // We receive only the events that the audit policy generates.
            // e.g. to enable event 4703 run -> auditpol /set /subcategory:"Token Right Adjusted Events"
            provider.OnEvent += (record) =>
            {
                Console.WriteLine($"Event {record.Id}({record.Name}) received.");

                if (record.Id == 4703) // "A user right was adjusted."
                {
                    var enabledPrivilegeList = record.GetUnicodeString("EnabledPrivilegeList", "");
                    var disabledPrivilegeList = record.GetUnicodeString("DisabledPrivilegeList", "");

                    Console.WriteLine($"\tEnabledPrivilegeList={enabledPrivilegeList}");
                    Console.WriteLine($"\tDisabledPrivilegeList={disabledPrivilegeList}");
                }
            };

            trace.Enable(provider);

            try
            {
                trace.Start();
            }
            catch (UnauthorizedAccessException)
            {
                // Without elevation, Start() itself is denied. When elevated, opening succeeds but
                // processing fails with ERROR_ACCESS_DENIED if the session's security descriptor
                // excludes this account (see above).
                Console.WriteLine("Access denied: run elevated, or as SYSTEM where EventLog-Security requires it.");
            }
        }
    }
}
