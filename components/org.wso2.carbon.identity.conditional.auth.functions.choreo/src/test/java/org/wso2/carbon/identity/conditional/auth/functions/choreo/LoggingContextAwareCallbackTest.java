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
import org.testng.Assert;
import org.testng.annotations.AfterClass;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Tests for {@link LoggingContextAwareCallback}.
 * <p>
 * Simulates an async HTTP client I/O thread that still holds the logging context of an earlier request, and checks
 * the logging context the callback runs with.
 */
public class LoggingContextAwareCallbackTest {

    private static final String CORRELATION_ID = "Correlation-ID";
    private static final String EARLIER_REQUEST = "earlier-request";

    private ExecutorService ioThread;

    @BeforeClass
    public void setUp() throws Exception {

        ioThread = Executors.newSingleThreadExecutor();
        ioThread.submit(() -> {
            MDC.clear();
            MDC.put(CORRELATION_ID, EARLIER_REQUEST);
        }).get();
    }

    @AfterClass
    public void tearDown() {

        ioThread.shutdownNow();
    }

    @AfterMethod
    public void clearLoggingContext() {

        MDC.clear();
    }

    @Test
    public void testIoThreadCarriesEarlierRequestContext() throws Exception {

        // Control: proves the simulated I/O thread really holds a stale context.
        Assert.assertEquals(ioThread.submit(() -> MDC.get(CORRELATION_ID)).get(), EARLIER_REQUEST);
    }

    @Test
    public void testUnwrappedCallbackLogsWithEarlierRequestContext() throws Exception {

        // Shows the problem the wrapper solves.
        MDC.put(CORRELATION_ID, "current-request");
        Assert.assertEquals(runOnIoThread(new RecordingCallback(), Outcome.COMPLETED), EARLIER_REQUEST);
    }

    @Test
    public void testCompletedRunsWithRequestContext() throws Exception {

        MDC.put(CORRELATION_ID, "current-request");
        FutureCallback<String> callback = new LoggingContextAwareCallback<>(new RecordingCallback());
        Assert.assertEquals(runOnIoThread(callback, Outcome.COMPLETED), "current-request");
    }

    @Test
    public void testFailedRunsWithRequestContext() throws Exception {

        MDC.put(CORRELATION_ID, "failed-request");
        FutureCallback<String> callback = new LoggingContextAwareCallback<>(new RecordingCallback());
        Assert.assertEquals(runOnIoThread(callback, Outcome.FAILED), "failed-request");
    }

    @Test
    public void testCancelledRunsWithRequestContext() throws Exception {

        MDC.put(CORRELATION_ID, "cancelled-request");
        FutureCallback<String> callback = new LoggingContextAwareCallback<>(new RecordingCallback());
        Assert.assertEquals(runOnIoThread(callback, Outcome.CANCELLED), "cancelled-request");
    }

    @Test
    public void testCallbackDoesNotInheritIoThreadContextWhenRequestHasNone() throws Exception {

        MDC.clear();
        FutureCallback<String> callback = new LoggingContextAwareCallback<>(new RecordingCallback());
        Assert.assertNull(runOnIoThread(callback, Outcome.COMPLETED));
    }

    @Test
    public void testIoThreadContextIsRestoredAfterCallback() throws Exception {

        MDC.put(CORRELATION_ID, "current-request");
        runOnIoThread(new LoggingContextAwareCallback<>(new RecordingCallback()), Outcome.COMPLETED);
        Assert.assertEquals(ioThread.submit(() -> MDC.get(CORRELATION_ID)).get(), EARLIER_REQUEST);
    }

    private enum Outcome { COMPLETED, FAILED, CANCELLED }

    /**
     * Invokes the callback on the simulated I/O thread and returns the correlation id the callback observed.
     */
    private String runOnIoThread(FutureCallback<String> callback, Outcome outcome) throws Exception {

        RecordingCallback.SEEN.set(null);
        ioThread.submit(() -> {
            switch (outcome) {
                case FAILED:
                    callback.failed(new Exception("simulated failure"));
                    break;
                case CANCELLED:
                    callback.cancelled();
                    break;
                default:
                    callback.completed("ok");
            }
        }).get();
        return RecordingCallback.SEEN.get();
    }

    private static class RecordingCallback implements FutureCallback<String> {

        private static final AtomicReference<String> SEEN = new AtomicReference<>();

        @Override
        public void completed(String result) {

            SEEN.set(MDC.get(CORRELATION_ID));
        }

        @Override
        public void failed(Exception ex) {

            SEEN.set(MDC.get(CORRELATION_ID));
        }

        @Override
        public void cancelled() {

            SEEN.set(MDC.get(CORRELATION_ID));
        }
    }
}
