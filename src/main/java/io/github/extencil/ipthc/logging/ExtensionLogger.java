package io.github.extencil.ipthc.logging;

import burp.api.montoya.logging.Logging;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Human-readable timestamped logger routed to Burp Suite's Extension Output and Errors tabs.
 */
public final class ExtensionLogger {

    private static final DateTimeFormatter TS_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final Consumer<String> outputSink;
    private final Consumer<String> errorSink;
    private final BooleanSupplier debugEnabled;

    public ExtensionLogger(Logging montoyaLogging, BooleanSupplier debugEnabled) {
        this(montoyaLogging::logToOutput, montoyaLogging::logToError, debugEnabled);
    }

    public ExtensionLogger(Consumer<String> outputSink, Consumer<String> errorSink, BooleanSupplier debugEnabled) {
        this.outputSink = outputSink;
        this.errorSink = errorSink;
        this.debugEnabled = debugEnabled;
    }

    public void info(String message) {
        outputSink.accept(format("INFO", message));
    }

    public void warn(String message) {
        outputSink.accept(format("WARN", message));
    }

    public void debug(String message) {
        if (debugEnabled.getAsBoolean()) {
            outputSink.accept(format("DEBUG", message));
        }
    }

    public void error(String message) {
        errorSink.accept(format("ERROR", message));
    }

    public void error(String message, Throwable throwable) {
        StringWriter sw = new StringWriter();
        sw.append(format("ERROR", message));
        if (throwable != null) {
            sw.append(System.lineSeparator());
            throwable.printStackTrace(new PrintWriter(sw));
        }
        errorSink.accept(sw.toString());
    }

    private static String format(String level, String message) {
        String padded = String.format("%-5s", level);
        return "[" + LocalDateTime.now().format(TS_FMT) + "] [" + padded + "] " + (message == null ? "" : message);
    }
}
