package io.github.extencil.ipthc.ui;

/** Formats a count with the right singular or plural noun. */
final class Plural {
    private Plural() {
    }

    static String of(long count, String singular) {
        return count + " " + (count == 1 ? singular : singular + "s");
    }
}
