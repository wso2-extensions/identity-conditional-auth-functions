/*
 * Copyright (c) 2026, WSO2 LLC. (http://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.conditional.auth.functions.choreo;

import org.apache.http.concurrent.FutureCallback;
import org.slf4j.MDC;

import java.util.Map;

/**
 * Runs a {@link FutureCallback} with the logging context (MDC) of the thread that created it.
 * <p>
 * The async HTTP client calls back on its own I/O threads, which are shared by every request that uses the client and
 * keep the logging context of whichever request created them. Without this wrapper, the callback's log lines carry
 * the correlation id of an unrelated, earlier request.
 *
 * @param <T> Result type of the callback.
 */
class LoggingContextAwareCallback<T> implements FutureCallback<T> {

    private final FutureCallback<T> delegate;
    private final Map<String, String> requestLoggingContext;

    /**
     * Wraps the callback with the logging context of the calling thread. Create it on the thread that sends the
     * request.
     *
     * @param delegate Callback to run.
     */
    LoggingContextAwareCallback(FutureCallback<T> delegate) {

        this.delegate = delegate;
        this.requestLoggingContext = MDC.getCopyOfContextMap();
    }

    @Override
    public void completed(T result) {

        Map<String, String> callbackThreadLoggingContext = applyLoggingContext(requestLoggingContext);
        try {
            delegate.completed(result);
        } finally {
            applyLoggingContext(callbackThreadLoggingContext);
        }
    }

    @Override
    public void failed(Exception ex) {

        Map<String, String> callbackThreadLoggingContext = applyLoggingContext(requestLoggingContext);
        try {
            delegate.failed(ex);
        } finally {
            applyLoggingContext(callbackThreadLoggingContext);
        }
    }

    @Override
    public void cancelled() {

        Map<String, String> callbackThreadLoggingContext = applyLoggingContext(requestLoggingContext);
        try {
            delegate.cancelled();
        } finally {
            applyLoggingContext(callbackThreadLoggingContext);
        }
    }

    /**
     * Sets the logging context of the current thread.
     *
     * @param loggingContext Logging context to set.
     * @return The logging context the thread had before.
     */
    private static Map<String, String> applyLoggingContext(Map<String, String> loggingContext) {

        Map<String, String> previousLoggingContext = MDC.getCopyOfContextMap();
        if (loggingContext == null || loggingContext.isEmpty()) {
            MDC.clear();
        } else {
            MDC.setContextMap(loggingContext);
        }
        return previousLoggingContext;
    }
}
