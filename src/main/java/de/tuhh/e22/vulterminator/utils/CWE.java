package de.tuhh.e22.vulterminator.utils;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class CWE {
    public static final Pattern CWE_REGEX = Pattern.compile("CWE-\\d+");
    public Set<String> VARIANTS;

    public CWE(String... v) {
        VARIANTS = new HashSet<>(List.of(v));
    }

    public boolean matches(String inputCWE) {
        Matcher matcher = CWE_REGEX.matcher(inputCWE);
        while (matcher.find()) {
            String found = matcher.group();
            if (VARIANTS.contains(found)) {
                return true;
            }
        }
        return false;
    }
}