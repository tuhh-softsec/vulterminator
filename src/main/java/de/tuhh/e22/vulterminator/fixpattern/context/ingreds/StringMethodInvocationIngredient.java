package de.tuhh.e22.vulterminator.fixpattern.context.ingreds;

public class StringMethodInvocationIngredient extends FixIngredient {

    public String methodName;
    public String className;
    public boolean isStatic;

    public StringMethodInvocationIngredient(String methodName, String className, boolean isStatic) {
        this.methodName = methodName;
        this.className = className;
        this.isStatic = isStatic;
    }
}
