// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#pragma once

#include <atomic>
#include <deque>
#include <type_traits>

#include "compiler_check.hpp"
#include "guid.hpp"
#include "provider.hpp"
#include "trace_context.hpp"
#include "etw.hpp"


namespace krabs { namespace details {
    template <typename T> class trace_manager;
} /* namespace details */ } /* namespace krabs */

namespace krabs { namespace testing {
    template <typename T> class trace_proxy;
} /* namespace testing */ } /* namespace krabs */


namespace krabs {

    /**
     * <summary>
     * Returns the type of the event record.
     * DecodingSourceXMLFile - The event was emitted by a manifest-based provider.
     * DecodingSourceWbem - The event was emitted by a MOF-based provider.
     * DecodingSourceWPP - The event was emitted by a WPP software tracing provider.
     * DecodingSourceTlg - The event was emitted by a TraceLogging provider.
     * </summary>
     */
    DECODING_SOURCE get_event_type(const EVENT_RECORD &record);

    template <typename T>
    class provider;

    /**
     * <summary>
     * Selected statistics about an ETW trace
     * </summary>
     */
    class trace_stats
    {
    public:
        const uint32_t buffersCount;
        const uint32_t buffersFree;
        const uint32_t buffersWritten;
        const uint32_t buffersLost;
        const uint64_t eventsTotal;
        const uint64_t eventsHandled;
        const uint32_t eventsLost;

        trace_stats(uint64_t eventsHandled, const EVENT_TRACE_PROPERTIES& props)
            : buffersCount(props.NumberOfBuffers)
            , buffersFree(props.FreeBuffers)
            , buffersWritten(props.BuffersWritten)
            , buffersLost(props.RealTimeBuffersLost)
            , eventsTotal(eventsHandled + props.EventsLost)
            , eventsHandled(eventsHandled)
            , eventsLost(props.EventsLost)
        { }
    };

    /**
     * <summary>
     *    Represents a single trace session that can have multiple
     *    enabled providers. Ideally, there should only need to be a
     *    single trace instance for all ETW user traces.
     * </summary>
     */
    template <typename T>
    class trace {
    public:

        typedef T trace_type;

        /**
         * <summary>
         *   Constructs a trace with an optional trace name, which can be
         *   any arbitrary, unique name.
         * </summary>
         *
         * <example>
         *   trace trace;
         *   trace namedTrace(L"Some special name");
         * </example>
         */
        trace(const std::wstring &name);
        trace(const wchar_t *name = L"");

        /**
         * <summary>
         *   Destructs the trace session and unregisters the session, if
         *   applicable.
         * </summary>
         *
         * <example>
         *   trace trace;
         *   // ~trace implicitly called
         * </example>
         */
        ~trace();

        /**
         * <summary>
         * Sets the trace properties for a session.
         * Must be called before open()/start().
         * See https://docs.microsoft.com/en-us/windows/win32/etw/event-trace-properties
         * for important details and restrictions.
         * Configurable properties are ->
         *  - BufferSize.  In KB. The maximum buffer size is 1024 KB.
         *  - MinimumBuffers. Minimum number of buffers is two per processor*.
         *  - MaximumBuffers.
         *  - FlushTimer. How often, in seconds, the trace buffers are forcibly flushed.
         *  - LogFileMode. EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING simulates a *single* sequential processor.
         * </summary>
         * <example>
         *    krabs::trace trace;
         *    EVENT_TRACE_PROPERTIES properties = { 0 };
         *    properties.BufferSize = 256;
         *    properties.MinimumBuffers = 12;
         *    properties.MaximumBuffers = 48;
         *    properties.FlushTimer = 1;
         *    properties.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
         *    trace.set_trace_properties(&properties);
         *    krabs::guid id(L"{A0C1853B-5C40-4B15-8766-3CF1C58F985A}");
         *    provider<> powershell(id);
         *    trace.enable(powershell);
         *    trace.start();
         * </example>
         */
        void set_trace_properties(const PEVENT_TRACE_PROPERTIES properties);

        /**
         * <summary>
         * Configures trace session settings.
         * Must be called after open().
         * See https://docs.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-tracesetinformation
         * for more information.
         * </summary>
         * <example>
         *    krabs::trace trace;
         *    // Adjust SE_SYSTEM_PROFILE_NAME token privilege through AdjustTokenPrivileges(...)
         *    // to enable stack tracing (not done in this example). Then:
         *    STACK_TRACING_EVENT_ID event_id = {0};
         *    event_id.EventGuid = krabs::guids::perf_info;
         *    event_id.Type = 46; // SampleProfile
         *    trace.open();
         *    trace.set_trace_information(TraceStackTracingInfo, &event_id, sizeof(STACK_TRACING_EVENT_ID));
         *    krabs::kernel_provider stack_walk_provider(EVENT_TRACE_FLAG_PROFILE, krabs::guids::stack_walk);
         *    trace.enable(stack_walk_provider);
         *    trace.process();
         * </example>
         */
        void set_trace_information(
            TRACE_INFO_CLASS information_class,
            PVOID trace_information,
            ULONG information_length);

        /**
         * <summary>
         * Configures trace to read from a file instead of realtime
         * Must be called before open().
         * See https://docs.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-tracesetinformation
         * for more information.
         * </summary>
         * <example>
         *    krabs::trace trace;
         *    trace.set_trace_filename(L"C:\merged.etl");
         *    trace.process();
         * </example>
         */
        void set_trace_filename(const std::wstring& filename);

        /**
         * <summary>
         * Enables the provider on the given user trace.
         * </summary>
         * <remarks>
         * The provider's configuration is captured at this point for any setting
         * that the trace itself has to act on - currently
         * enable_trace_logging_full_schema_hashing(). Configure the provider
         * before enabling it.
         * </remarks>
         * <example>
         *    krabs::trace trace;
         *    krabs::guid id(L"{A0C1853B-5C40-4B15-8766-3CF1C58F985A}");
         *    provider<> powershell(id);
         *    trace.enable(powershell);
         * </example>
         */
        void enable(const typename T::provider_type &p);

        /**
         * <summary>
         * Starts a trace session.
         * </summary>
         * <example>
         *    krabs::trace trace;
         *    krabs::guid id(L"{A0C1853B-5C40-4B15-8766-3CF1C58F985A}");
         *    provider<> powershell(id);
         *    trace.enable(powershell);
         *    trace.start();
         * </example>
         */
        void start();

        /**
         * <summary>
         * Closes a trace session. Stops the named session, even if this object
         * never opened it, unless open() or start() attached to an existing session
         * it could not stop; then it only stops consuming it.
         * </summary>
         * <example>
         *    krabs::trace trace;
         *    krabs::guid id(L"{A0C1853B-5C40-4B15-8766-3CF1C58F985A}");
         *    provider<> powershell(id);
         *    trace.enable(powershell);
         *    trace.start();
         *    trace.stop();
         * </example>
         */
        void stop();

        /**
        * <summary>
        * Opens a trace session.
        * This is an optional call before start() if you need the trace
        * registered with the ETW subsystem before you start processing events.
        * </summary>
        * <example>
        *    krabs::trace trace;
        *    krabs::guid id(L"{A0C1853B-5C40-4B15-8766-3CF1C58F985A}");
        *    provider<> powershell(id);
        *    trace.enable(powershell);
        *    auto logfile = trace.open();
        * </example>
        */
        EVENT_TRACE_LOGFILE open();

        /**
        * <summary>
        * Start processing events for an already opened session.
        * </summary>
        * <example>
        *    krabs::trace trace;
        *    krabs::guid id(L"{A0C1853B-5C40-4B15-8766-3CF1C58F985A}");
        *    provider<> powershell(id);
        *    trace.enable(powershell);
        *    trace.open();
        *    trace.process();
        * </example>
        */
        void process();

        /**
         * <summary>
         * Queries the trace session to get stats about
         * events lost and buffers handled.
         * </summary>
         */
        trace_stats query_stats();

        /**
         * <summary>
         * Returns the number of buffers that were processed.
         * </summary>
         * <example>
         *    krabs::trace trace;
         *    krabs::guid id(L"{A0C1853B-5C40-4B15-8766-3CF1C58F985A}");
         *    provider<> powershell(id);
         *    trace.enable(powershell);
         *    trace.start();
         *    trace.stop();
         *    std::wcout << trace.buffers_processed() << std::endl;
         * </example>
         */
        size_t buffers_processed() const;

        /**
         * <summary>
         * Adds a function to call when an event is fired which has no corresponding provider.
         * </summary>
         *
         * <param name="callback">the function to call into</param>
         * <example>
         *    void my_fun(const EVENT_RECORD &record) { ... }
         *    // ...
         *    krabs::trace trace;
         *    trace.set_default_event_callback(my_fun);
         * </example>
         *
         * <example>
         *    auto fun = [&](const EVENT_RECORD &record) {...}
         *    krabs::trace trace;
         *    trace.set_default_event_callback(fun);
         * </example>
         */
        void set_default_event_callback(c_provider_callback callback);

        /**
         * <summary>
         * Sets a callback to handle errors encountered while enabling user-trace providers
         * via EnableTraceEx2.
         * The callback receives the provider GUID and the exception raised by the enable
         * operation. Return true to handle the error and continue enabling the remaining
         * providers; return false to rethrow the exception. If no callback is set, the
         * exception is rethrown.
         * </summary>
         *
         * <param name="callback">the function to call when a provider cannot be enabled</param>
         * <example>
         *    bool on_enable_error(const krabs::guid& id, const std::exception& error)
         *    {
         *        return true;
         *    }
         *
         *    krabs::trace trace;
         *    trace.set_enable_provider_error_callback(on_enable_error);
         * </example>
         */
        void set_enable_provider_error_callback(c_enable_provider_error_callback callback);

        /**
         * <summary>
         * Sets whether to enable getting schema information for MOF events.
         * Default behavior is to get schema information for MOF events.
         * </summary>
         *
         * <param name="mof_events_enabled">false to disable MOF events</param>
         * <example>
         *    krabs::trace trace;
         *    trace.set_mof_event_processing_enabled(false);
         * </example>
         */
        void set_mof_event_processing_enabled(bool mof_events_enabled);

        /**
         * <summary>
         * Sets whether to enable getting schema information for WPP events.
         * Default behavior is to get schema information for WPP events.
         * </summary>
         *
         * <param name="wpp_events_enabled">false to disable WPP events</param>
         * <example>
         *    krabs::trace trace;
         *    trace.set_wpp_event_processing_enabled(false);
         * </example>
         */
        void set_wpp_event_processing_enabled(bool wpp_events_enabled);

    private:

        /**
         * <summary>
         *   Invoked when an event occurs in the underlying ETW session.
         * </summary>
         */
        void on_event(const EVENT_RECORD &);

    private:
        std::wstring name_;
        std::wstring logFilename_;
        std::deque<std::reference_wrapper<const typename T::provider_type>> providers_;

        TRACEHANDLE registrationHandle_;
        TRACEHANDLE sessionHandle_;

        size_t buffersRead_;
        uint64_t eventsHandled_;

        EVENT_TRACE_PROPERTIES properties_;

        trace_context context_;

        provider_callback default_callback_ = nullptr;
        enable_provider_error_callback enable_error_callback_ = nullptr;

        bool mof_events_enabled_ = true;
        bool wpp_events_enabled_ = true;

        // Set when open()/start() found an existing session it could not stop and
        // consumes it instead (e.g. EventLog-Security). stop() never stops such a
        // session; it only releases this consumer. Atomic because stop() usually
        // runs on a different thread from start().
        std::atomic<bool> attached_{ false };

    private:
        template <typename T>
        friend class details::trace_manager;

        template <typename T>
        friend class testing::trace_proxy;

        friend typename T;
    };

    // Implementation
    // ------------------------------------------------------------------------

    inline DECODING_SOURCE get_event_type(const EVENT_RECORD& record)
    {
        // The logic is reverse-engineered from tdh!TdhGetEventInformation
        auto has_ext_event_schema_tl = [](const EVENT_RECORD& record) {
            if (record.ExtendedDataCount) {
                for (USHORT i = 0; i < record.ExtendedDataCount; i++) {
                    if (record.ExtendedData[i].ExtType == EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL)
                        return true;
                }
            }
            return false;
        };
        if (record.EventHeader.Flags & EVENT_HEADER_FLAG_TRACE_MESSAGE)
            return DecodingSourceWPP;
        else if (record.EventHeader.EventDescriptor.Channel == 11 || has_ext_event_schema_tl(record))
            return DecodingSourceTlg;
        else if (record.EventHeader.Flags & EVENT_HEADER_FLAG_CLASSIC_HEADER)
            return DecodingSourceWbem;
        else
            return DecodingSourceXMLFile;
    }

    template <typename T>
    trace<T>::trace(const std::wstring &name)
    : registrationHandle_(INVALID_PROCESSTRACE_HANDLE)
    , sessionHandle_(INVALID_PROCESSTRACE_HANDLE)
    , eventsHandled_(0)
    , buffersRead_(0)
    , context_()
    {
        name_ = T::enforce_name_policy(name);
        ZeroMemory(&properties_, sizeof(EVENT_TRACE_PROPERTIES));
    }

    template <typename T>
    trace<T>::trace(const wchar_t *name)
    : registrationHandle_(INVALID_PROCESSTRACE_HANDLE)
    , sessionHandle_(INVALID_PROCESSTRACE_HANDLE)
    , eventsHandled_(0)
    , buffersRead_(0)
    , context_()
    {
        name_ = T::enforce_name_policy(name);
        ZeroMemory(&properties_, sizeof(EVENT_TRACE_PROPERTIES));
    }

    template <typename T>
    trace<T>::~trace()
    {
        // A destructor must not throw; call stop() explicitly to observe errors.
        try {
            stop();
        }
        catch (const std::exception&) {
        }
    }

    template <typename T>
    void trace<T>::set_trace_properties(const PEVENT_TRACE_PROPERTIES properties)
    {
        properties_.BufferSize = properties->BufferSize;
        properties_.MinimumBuffers = properties->MinimumBuffers;
        properties_.MaximumBuffers = properties->MaximumBuffers;
        properties_.FlushTimer = properties->FlushTimer;
        properties_.LogFileMode = properties->LogFileMode;
    }

    template <typename T>
    void trace<T>::set_trace_information(
        TRACE_INFO_CLASS information_class,
        PVOID trace_information,
        ULONG information_length)
    {
        details::trace_manager<trace> manager(*this);
        manager.set_trace_information(information_class, trace_information, information_length);
    }

    template <typename T>
    void trace<T>::set_trace_filename(const std::wstring& filename)
    {
        logFilename_ = filename;
    }

    template <typename T>
    void trace<T>::on_event(const EVENT_RECORD &record)
    {
        ++eventsHandled_;
        T::forward_events(record, *this);
    }

    template <typename T>
    void trace<T>::enable(const typename T::provider_type &p)
    {
        providers_.push_back(std::ref(p));

        // Kernel providers never emit TraceLogging events, so there is nothing
        // for them to opt into.
        if constexpr (!std::is_same_v<typename T::provider_type, krabs::kernel_provider>) {
            if (p.trace_logging_full_schema_hashing_enabled()) {
                context_.schema_locator.enable_trace_logging_full_schema_hashing(p.guid_);
            }
        }
    }

    template <typename T>
    void trace<T>::start()
    {
        eventsHandled_ = 0;

        details::trace_manager<trace> manager(*this);
        manager.start();
    }

    template <typename T>
    void trace<T>::stop()
    {
        details::trace_manager<trace> manager(*this);
        manager.stop();
    }

    template <typename T>
    EVENT_TRACE_LOGFILE trace<T>::open()
    {
        eventsHandled_ = 0;

        details::trace_manager<trace> manager(*this);
        return manager.open();
    }

    template <typename T>
    void trace<T>::process()
    {
        eventsHandled_ = 0;

        details::trace_manager<trace> manager(*this);
        manager.process();
    }

    template <typename T>
    trace_stats trace<T>::query_stats()
    {
        details::trace_manager<trace> manager(*this);
        return { eventsHandled_, manager.query() };
    }

    template <typename T>
    size_t trace<T>::buffers_processed() const
    {
        return buffersRead_;
    }

    template <typename T>
    void trace<T>::set_default_event_callback(c_provider_callback callback)
    {
        default_callback_ = callback;
    }

    template <typename T>
    void trace<T>::set_enable_provider_error_callback(c_enable_provider_error_callback callback)
    {
        enable_error_callback_ = callback;
    }

    template <typename T>
    void trace<T>::set_mof_event_processing_enabled(bool mof_events_enabled)
    {
        mof_events_enabled_ = mof_events_enabled;
    }

    template <typename T>
    void trace<T>::set_wpp_event_processing_enabled(bool wpp_events_enabled)
    {
        wpp_events_enabled_ = wpp_events_enabled;
    }
}
