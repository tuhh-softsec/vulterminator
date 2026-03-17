package de.tuhh.e22.vulterminator.utils;

public class CWEHelper {

    public static final CWE RANDOM_GENERATION = new CWE("CWE-331", "CWE-332", "CWE-333", "CWE-335", "CWE-338");

    public static final CWE DESERIALIZATION = new CWE("CWE-502");

    public static final CWE INPUT_SANITIZATION = new CWE("CWE-74", "CWE-79", "CWE-89");

    public static final CWE INFINITE_LOOP = new CWE("CWE-835");

    public static final CWE XXE = new CWE("CWE-611");

    public static final CWE PATH_TRAVERSAL = new CWE("CWE-22");
}
