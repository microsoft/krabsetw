// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#include "CppUnitTest.h"
#include <atomic>
#include <chrono>
#include <future>
#include <krabs.hpp>

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

namespace krabs { namespace testing {
    struct attach_seam {};

    // krabs::trace befriends every trace_proxy, so this test-only specialization can
    // mark a trace as attached without a session that refuses STOP (EventLog-Security).
    template <>
    class trace_proxy<attach_seam> {
    public:
        static void mark_attached(krabs::user_trace& trace)
        {
            trace.attached_ = true;
        }
    };
} }

namespace krabstests
{
    constexpr auto TEST_TRACE_NAME = L"krabs test named trace";

    // Raw ETW control calls: a krabs::user_trace used only to query would itself
    // stop the named session when destroyed.
    struct control_trace_info
    {
        EVENT_TRACE_PROPERTIES properties;
        wchar_t names[2 * 1024];
    };

    static ULONG control_session(const wchar_t* name, ULONG code)
    {
        control_trace_info info = {};
        info.properties.Wnode.BufferSize = sizeof(info);
        info.properties.LoggerNameOffset = offsetof(control_trace_info, names);
        return ControlTraceW(0, name, &info.properties, code);
    }

    static bool session_exists(const wchar_t* name)
    {
        return control_session(name, EVENT_TRACE_CONTROL_QUERY) == ERROR_SUCCESS;
    }

    // Stops the named session when the test exits, including on a failed assertion,
    // so a test never leaves a session running on the machine.
    struct stop_session_on_exit
    {
        const wchar_t* name;
        ~stop_session_on_exit() { control_session(name, EVENT_TRACE_CONTROL_STOP); }
    };

    // A provider registered by the test itself, so the test can tell when a
    // consumer is receiving events.
    struct test_event_source
    {
        krabs::guid id = krabs::guid::random_guid();
        REGHANDLE handle = 0;
        test_event_source() { EventRegister(id, nullptr, nullptr, &handle); }
        ~test_event_source() { EventUnregister(handle); }
        void write() const { EventWriteString(handle, 0, 0, L"krabs test event"); }
    };

    static DWORD WINAPI threadproc(void*)
    {
        krabs::provider<> foo(L"Microsoft-Windows-WinINet");
        return 0;
    }

    static DWORD WINAPI starttrace_threadproc(void*)
    {
        krabs::user_trace trace(TEST_TRACE_NAME);
        krabs::provider<> foo(L"Microsoft-Windows-WinINet");
        trace.enable(foo);
        trace.start();
        return 0;
    }

    TEST_CLASS(test_user_providers)
    {
    public:

        TEST_METHOD(should_be_instantiatable_compilation_test)
        {
            krabs::provider<> foo(krabs::guid::random_guid());
        }

        TEST_METHOD(should_be_instantiatable_by_name)
        {
            // Because of VS's goobiness, we need a new thread
            // to create this type in. VS Test Runner starts the current
            // thread and initializes the STA COM apartment but krabsetw
            // wants to initialize as a MTA COM apartment.
            DWORD thread_id = 0;

             HANDLE my_thread = CreateThread(
                nullptr,
                0,
                reinterpret_cast<LPTHREAD_START_ROUTINE>(threadproc),
                nullptr,
                0,
                &thread_id);

            Assert::IsFalse(my_thread == nullptr);

            // Infinite wait... which should actually be fine
            // since we are literally creating a type and returning.
            WaitForSingleObject(my_thread, INFINITE);

            if (my_thread != nullptr) CloseHandle(my_thread);
        }

        TEST_METHOD(should_allow_event_registration)
        {
            krabs::provider<> foo(krabs::guid::random_guid());
            foo.add_on_event_callback([](const EVENT_RECORD &, const krabs::trace_context &) {});
        }

        TEST_METHOD(should_allow_any_all_level_flag_settings)
        {
            krabs::provider<> foo(krabs::guid::random_guid());
            foo.any(0x23);
            foo.all(0xFF);
            foo.level(0x0);
        }

        TEST_METHOD(should_be_addable_to_user_trace)
        {
            krabs::user_trace trace;
            krabs::provider<> foo(krabs::guid::random_guid());
            trace.enable(foo);
        }

        TEST_METHOD(should_allow_user_trace_stop_by_name_without_start)
        {
            // start a trace in another thread and orphan it
            DWORD thread_id = 0;
            HANDLE my_thread = CreateThread(
                nullptr,
                0,
                reinterpret_cast<LPTHREAD_START_ROUTINE>(starttrace_threadproc),
                nullptr,
                0,
                &thread_id);
            Assert::IsFalse(my_thread == nullptr);

            // create a new user_trace with the same name
            // we never call open/start for this user_trace ourselves, but
            // we can still query it to determine if a trace with a
            // matching name is running
            krabs::user_trace trace(TEST_TRACE_NAME);
            while (0 == trace.query_stats().buffersCount) {
                Sleep(500);
            }

            // and we can stop traces by name
            trace.stop();

            // wait for the orphaned trace to stop, and its thread to return
            WaitForSingleObject(my_thread, INFINITE);
            CloseHandle(my_thread);

            // no buffers --> trace has stopped
            Assert::IsTrue(0 == trace.query_stats().buffersCount);
        }

        TEST_METHOD(should_stop_session_it_created_when_destroyed)
        {
            constexpr auto name = L"krabs test destructor stops session";
            stop_session_on_exit cleanup{ name };
            {
                krabs::user_trace trace(name);
                krabs::provider<> foo(L"Microsoft-Windows-WinINet");
                trace.enable(foo);
                trace.open();
                Assert::IsTrue(session_exists(name));
            }
            Assert::IsFalse(session_exists(name));
        }

        TEST_METHOD(should_only_close_attached_session_when_stopped)
        {
            constexpr auto name = L"krabs test attached session";
            stop_session_on_exit cleanup{ name };
            test_event_source source;
            std::atomic<bool> delivered{ false };
            {
                krabs::user_trace trace(name);
                krabs::provider<> provider(source.id);
                provider.add_on_event_callback([&delivered](const EVENT_RECORD&, const krabs::trace_context&) {
                    delivered = true;
                });
                trace.enable(provider);
                trace.open();
                krabs::testing::trace_proxy<krabs::testing::attach_seam>::mark_attached(trace);

                auto consumer = std::async(std::launch::async, [&trace] { trace.process(); });

                // Wait until ProcessTrace() is delivering events, so stop() closes a live consumer.
                for (int i = 0; i < 200 && !delivered; i++) {
                    source.write();
                    Sleep(50);
                }
                if (!delivered) {
                    // Release ProcessTrace() first, or the future's destructor would block.
                    control_session(name, EVENT_TRACE_CONTROL_STOP);
                    consumer.wait();
                    Assert::Fail(L"the consumer never received a test event");
                }

                try {
                    trace.stop();
                }
                catch (...) {
                    // Release ProcessTrace() first, or the future's destructor would block.
                    control_session(name, EVENT_TRACE_CONTROL_STOP);
                    consumer.wait();
                    throw;
                }
                if (consumer.wait_for(std::chrono::seconds(10)) != std::future_status::ready) {
                    control_session(name, EVENT_TRACE_CONTROL_STOP);
                    consumer.wait();
                    Assert::Fail(L"stop() did not release ProcessTrace() for an attached session");
                }
                consumer.get();

                // A second stop() and the destructor also leave the session running.
                trace.stop();
            }
            Assert::IsTrue(session_exists(name));
        }

        TEST_METHOD(should_get_same_trace_flags_as_set)
        {
            // Take up the full width of the datatype.
            const ULONG FLAGS = 0xFFFFFFFF;

            krabs::provider<> foo(krabs::guid::random_guid());
            foo.trace_flags(FLAGS);
            Assert::IsTrue(foo.trace_flags() == FLAGS);
        }
    };
}