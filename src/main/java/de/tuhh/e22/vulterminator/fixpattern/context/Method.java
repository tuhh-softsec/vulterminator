package de.tuhh.e22.vulterminator.fixpattern.context;

import java.util.List;

/**
 * Information of method defined in code program.
 *
 * @author kui.liu
 */
public class Method {

    private String packageName;
    private String className;
    private ModifierType modifier;
    private String returnType;
    private String methodName;
    private List<String> parameterTypes;
    private List<String> exceptionTypes;
    private boolean isConstructor;

    public Method(String className, ModifierType modifier, String returnType, String methodName,
                  List<String> parameterTypes, List<String> exceptionTypes, boolean isConstructor) {
        super();
//		this.packageName = packageName;
        this.className = className;
        this.modifier = modifier;
        this.returnType = returnType;
        this.methodName = methodName;
        this.parameterTypes = parameterTypes;
        this.exceptionTypes = exceptionTypes;
        this.isConstructor = isConstructor;
    }

    public String getPackageName() {
        return packageName;
    }

    public String getClassName() {
        return className;
    }

    public ModifierType getModifier() {
        return modifier;
    }

    public String getReturnType() {
        return returnType;
    }

    public String getMethodName() {
        return methodName;
    }

    public List<String> getParameterTypes() {
        return parameterTypes;
    }

    public List<String> getExceptionTypes() {
        return exceptionTypes;
    }

    public boolean isConstructor() {
        return isConstructor;
    }

}
