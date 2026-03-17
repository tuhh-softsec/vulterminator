package de.tuhh.e22.vulterminator.fixpattern.context;

public enum MethodInvocationType {
    Constructor,     // Constructor of the current class.
    SuperConstructor,
    TypeConstructor, // Constructor of other class.
}
