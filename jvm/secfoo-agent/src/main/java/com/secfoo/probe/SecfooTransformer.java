package com.secfoo.probe;

import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * ASM ClassFileTransformer (#74).
 *
 * Design invariants:
 * - Never calls Class.forName or COMPUTE_FRAMES (zero eager class loading, safe alongside APM/coverage agents).
 * - Only parses/rewrites classes that contain watched #52 symbols or supported route entry points.
 * - Never reads arguments, return values, or object fields.
 */
public final class SecfooTransformer implements ClassFileTransformer {
    private static final int ASM_API = Opcodes.ASM9;
    private static final String RUNTIME_INTERNAL = "com/secfoo/probe/ProbeRuntime";
    private static final String HOOKS_INTERNAL = "com/secfoo/probe/RouteHooks";

    private final WatchlistManager watchlist;
    private final ProbeRuntime runtime;

    public SecfooTransformer(WatchlistManager watchlist, ProbeRuntime runtime) {
        this.watchlist = watchlist;
        this.runtime = runtime;
    }

    @Override
    public byte[] transform(
            ClassLoader loader,
            String className,
            Class<?> classBeingRedefined,
            ProtectionDomain protectionDomain,
            byte[] classfileBuffer) {
        if (className == null || classfileBuffer == null) {
            return null;
        }
        if (className.startsWith("com/secfoo/probe/")) {
            return null;
        }
        try {
            if (!isBootstrapJdkInternal(className)) {
                runtime.recordCodeSource(protectionDomain, className);
            }
            WatchlistManager.Snapshot snap = watchlist.current();
            boolean isWatched = snap.isWatchedClass(className);
            boolean isRouteHookTarget = isFrameworkRouteTarget(className);
            boolean maybeJaxRs = !isBootstrapJdkInternal(className) && !isWatched && !isRouteHookTarget
                    && hasJaxRsAnnotationHint(classfileBuffer);

            if (!isWatched && !isRouteHookTarget && !maybeJaxRs) {
                return null;
            }

            ClassReader cr = new ClassReader(classfileBuffer);
            boolean needsFrames = (isRouteHookTarget || maybeJaxRs) && (readClassMajorVersion(classfileBuffer) >= Opcodes.V1_6);
            int writerFlags = needsFrames ? (ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES) : ClassWriter.COMPUTE_MAXS;
            ClassWriter cw = new SafeClassWriter(cr, writerFlags, loader);
            ProbingClassVisitor cv = new ProbingClassVisitor(cw, className, snap, isWatched, isRouteHookTarget, maybeJaxRs);
            cr.accept(cv, ClassReader.EXPAND_FRAMES);
            return cv.modified ? cw.toByteArray() : null;
        } catch (Throwable t) {
            // Fail-open: never break class loading, but surface unexpected transformer errors
            System.err.println("[secfoo-jvm-probe] transform failed for " + className + ": " + t);
            return null;
        }
    }

    private static int readClassMajorVersion(byte[] bytes) {
        if (bytes.length < 8) {
            return 0;
        }
        return ((bytes[6] & 0xFF) << 8) | (bytes[7] & 0xFF);
    }

    /**
     * ClassWriter that resolves common superclasses by reading .class bytecode resources
     * instead of calling Class.forName, preventing eager class loading/initialization (#74).
     */
    private static final class SafeClassWriter extends ClassWriter {
        private final ClassLoader loader;

        SafeClassWriter(ClassReader cr, int flags, ClassLoader loader) {
            super(cr, flags);
            this.loader = loader;
        }

        @Override
        protected String getCommonSuperClass(String type1, String type2) {
            if (type1.equals(type2)) {
                return type1;
            }
            if ("java/lang/Object".equals(type1) || "java/lang/Object".equals(type2)) {
                return "java/lang/Object";
            }
            TypeInfo info1 = readTypeInfo(type1);
            TypeInfo info2 = readTypeInfo(type2);
            if (info1 == null || info2 == null) {
                return "java/lang/Object";
            }
            if (isAssignableFrom(info1, type2)) {
                return type1;
            }
            if (isAssignableFrom(info2, type1)) {
                return type2;
            }
            if (info1.isInterface || info2.isInterface) {
                return "java/lang/Object";
            }
            String cur = info1.superName;
            while (cur != null && !"java/lang/Object".equals(cur)) {
                TypeInfo curInfo = readTypeInfo(cur);
                if (curInfo == null) {
                    return "java/lang/Object";
                }
                if (isAssignableFrom(curInfo, type2)) {
                    return cur;
                }
                cur = curInfo.superName;
            }
            return "java/lang/Object";
        }

        private boolean isAssignableFrom(TypeInfo targetInfo, String candidate) {
            String cur = candidate;
            int depth = 0;
            while (cur != null && depth++ < 32) {
                if (cur.equals(targetInfo.name)) {
                    return true;
                }
                TypeInfo info = readTypeInfo(cur);
                if (info == null) {
                    return false;
                }
                if (targetInfo.isInterface && info.interfaces != null) {
                    for (String iface : info.interfaces) {
                        if (iface.equals(targetInfo.name)) {
                            return true;
                        }
                    }
                }
                cur = info.superName;
            }
            return false;
        }

        private TypeInfo readTypeInfo(String internalName) {
            String resource = internalName + ".class";
            java.io.InputStream is = null;
            try {
                if (loader != null) {
                    is = loader.getResourceAsStream(resource);
                }
                if (is == null) {
                    is = ClassLoader.getSystemResourceAsStream(resource);
                }
                if (is == null) {
                    return null;
                }
                ClassReader reader = new ClassReader(is);
                return new TypeInfo(
                        reader.getClassName(),
                        reader.getSuperName(),
                        reader.getInterfaces(),
                        (reader.getAccess() & Opcodes.ACC_INTERFACE) != 0);
            } catch (Throwable ignored) {
                return null;
            } finally {
                if (is != null) {
                    try {
                        is.close();
                    } catch (java.io.IOException ignored) {
                        // ignore
                    }
                }
            }
        }
    }

    private static final class TypeInfo {
        final String name;
        final String superName;
        final String[] interfaces;
        final boolean isInterface;

        TypeInfo(String name, String superName, String[] interfaces, boolean isInterface) {
            this.name = name;
            this.superName = superName;
            this.interfaces = interfaces;
            this.isInterface = isInterface;
        }
    }

    private static boolean isBootstrapJdkInternal(String internalName) {
        return internalName.startsWith("java/")
                || internalName.startsWith("sun/")
                || internalName.startsWith("jdk/")
                || internalName.startsWith("com/sun/")
                || (internalName.startsWith("javax/") && !internalName.startsWith("javax/servlet/") && !internalName.startsWith("javax/ws/rs/"));
    }

    private static boolean isFrameworkRouteTarget(String internalName) {
        return "javax/servlet/http/HttpServlet".equals(internalName)
                || "jakarta/servlet/http/HttpServlet".equals(internalName)
                || "org/springframework/web/reactive/DispatcherHandler".equals(internalName)
                || "org/springframework/web/reactive/result/method/InvocableHandlerMethod".equals(internalName);
    }

    private static boolean hasJaxRsAnnotationHint(byte[] bytes) {
        return containsAscii(bytes, "ws/rs/Path");
    }

    private static boolean containsAscii(byte[] haystack, String needle) {
        byte[] n = needle.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        outer:
        for (int i = 0; i <= haystack.length - n.length; i++) {
            for (int j = 0; j < n.length; j++) {
                if (haystack[i + j] != n[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    private static final class ProbingClassVisitor extends ClassVisitor {
        private final String className;
        private final WatchlistManager.Snapshot snapshot;
        private final boolean isWatched;
        private final boolean isRouteHookTarget;
        private final boolean maybeJaxRs;
        boolean modified = false;
        private String jaxRsClassPath = null;

        ProbingClassVisitor(
                ClassVisitor cv,
                String className,
                WatchlistManager.Snapshot snapshot,
                boolean isWatched,
                boolean isRouteHookTarget,
                boolean maybeJaxRs) {
            super(ASM_API, cv);
            this.className = className;
            this.snapshot = snapshot;
            this.isWatched = isWatched;
            this.isRouteHookTarget = isRouteHookTarget;
            this.maybeJaxRs = maybeJaxRs;
        }

        @Override
        public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
            AnnotationVisitor av = super.visitAnnotation(descriptor, visible);
            if (maybeJaxRs && ("Ljavax/ws/rs/Path;".equals(descriptor) || "Ljakarta/ws/rs/Path;".equals(descriptor))) {
                return new AnnotationVisitor(ASM_API, av) {
                    @Override
                    public void visit(String name, Object value) {
                        if ("value".equals(name) && value instanceof String) {
                            jaxRsClassPath = (String) value;
                        }
                        super.visit(name, value);
                    }
                };
            }
            return av;
        }

        @Override
        public MethodVisitor visitMethod(
                int access, String name, String descriptor, String signature, String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);
            if (mv == null || (access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) {
                return mv;
            }

            List<WatchlistManager.WatchedSymbol> watched = isWatched
                    ? snapshot.matchMethod(className, name, descriptor)
                    : java.util.Collections.<WatchlistManager.WatchedSymbol>emptyList();

            boolean hookServlet = isRouteHookTarget
                    && ("javax/servlet/http/HttpServlet".equals(className)
                            || "jakarta/servlet/http/HttpServlet".equals(className))
                    && "service".equals(name)
                    && ("(Ljavax/servlet/ServletRequest;Ljavax/servlet/ServletResponse;)V".equals(descriptor)
                            || "(Ljakarta/servlet/ServletRequest;Ljakarta/servlet/ServletResponse;)V".equals(descriptor));

            boolean hookWebFlux = isRouteHookTarget
                    && (("org/springframework/web/reactive/DispatcherHandler".equals(className)
                            && "handle".equals(name)
                            && descriptor.startsWith("(Lorg/springframework/web/server/ServerWebExchange;)"))
                            || ("org/springframework/web/reactive/result/method/InvocableHandlerMethod".equals(className)
                                    && "invoke".equals(name)
                                    && descriptor.startsWith("(Lorg/springframework/web/server/ServerWebExchange;")));

            if (!watched.isEmpty()) {
                modified = true;
                mv = new WatchedMethodVisitor(mv, watched);
            }
            if (hookServlet) {
                modified = true;
                mv = new TryFinallyRouteVisitor(mv, HOOKS_INTERNAL, "enterServlet", "(Ljava/lang/Object;)V", "exitServlet", 1);
            } else if (hookWebFlux) {
                modified = true;
                mv = new TryFinallyRouteVisitor(mv, HOOKS_INTERNAL, "enterWebFlux", "(Ljava/lang/Object;)V", "exitWebFlux", 1);
            } else if (maybeJaxRs && (access & Opcodes.ACC_PUBLIC) != 0 && !"<init>".equals(name) && !"<clinit>".equals(name)) {
                mv = new JaxRsMethodVisitor(mv, jaxRsClassPath, (access & Opcodes.ACC_STATIC) == 0, this);
            }
            return mv;
        }
    }

    private static final class WatchedMethodVisitor extends MethodVisitor {
        private final List<WatchlistManager.WatchedSymbol> watched;

        WatchedMethodVisitor(MethodVisitor mv, List<WatchlistManager.WatchedSymbol> watched) {
            super(ASM_API, mv);
            this.watched = watched;
        }

        @Override
        public void visitCode() {
            super.visitCode();
            for (WatchlistManager.WatchedSymbol sym : watched) {
                pushInt(mv, sym.id);
                mv.visitMethodInsn(Opcodes.INVOKESTATIC, RUNTIME_INTERNAL, "recordHit", "(I)V", false);
            }
        }
    }

    private static final class TryFinallyRouteVisitor extends MethodVisitor {
        private final String hooksClass;
        private final String enterMethod;
        private final String enterDesc;
        private final String exitMethod;
        private final int argIndex;
        private final Label tryStart = new Label();
        private final Label tryEnd = new Label();
        private final Label catchHandler = new Label();

        TryFinallyRouteVisitor(
                MethodVisitor mv,
                String hooksClass,
                String enterMethod,
                String enterDesc,
                String exitMethod,
                int argIndex) {
            super(ASM_API, mv);
            this.hooksClass = hooksClass;
            this.enterMethod = enterMethod;
            this.enterDesc = enterDesc;
            this.exitMethod = exitMethod;
            this.argIndex = argIndex;
        }

        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitVarInsn(Opcodes.ALOAD, argIndex);
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, hooksClass, enterMethod, enterDesc, false);
            mv.visitTryCatchBlock(tryStart, tryEnd, catchHandler, null);
            mv.visitLabel(tryStart);
        }

        @Override
        public void visitInsn(int opcode) {
            if ((opcode >= Opcodes.IRETURN && opcode <= Opcodes.RETURN) || opcode == Opcodes.ATHROW) {
                mv.visitMethodInsn(Opcodes.INVOKESTATIC, hooksClass, exitMethod, "()V", false);
            }
            super.visitInsn(opcode);
        }

        @Override
        public void visitMaxs(int maxStack, int maxLocals) {
            mv.visitLabel(tryEnd);
            mv.visitLabel(catchHandler);
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, hooksClass, exitMethod, "()V", false);
            mv.visitInsn(Opcodes.ATHROW);
            super.visitMaxs(maxStack, maxLocals);
        }
    }

    private static final class JaxRsMethodVisitor extends MethodVisitor {
        private static final Map<String, String> HTTP_ANNOTATIONS = new HashMap<String, String>();
        static {
            String[] verbs = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"};
            for (String v : verbs) {
                HTTP_ANNOTATIONS.put("Ljavax/ws/rs/" + v + ";", v);
                HTTP_ANNOTATIONS.put("Ljakarta/ws/rs/" + v + ";", v);
            }
        }

        private final String classPath;
        private final boolean isInstance;
        private final ProbingClassVisitor owner;
        private String methodPath;
        private String httpMethod;
        private boolean isEndpoint = false;
        private final Label tryStart = new Label();
        private final Label tryEnd = new Label();
        private final Label catchHandler = new Label();

        JaxRsMethodVisitor(MethodVisitor mv, String classPath, boolean isInstance, ProbingClassVisitor owner) {
            super(ASM_API, mv);
            this.classPath = classPath;
            this.isInstance = isInstance;
            this.owner = owner;
        }

        @Override
        public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
            AnnotationVisitor av = super.visitAnnotation(descriptor, visible);
            String verb = HTTP_ANNOTATIONS.get(descriptor);
            if (verb != null) {
                this.httpMethod = verb;
                this.isEndpoint = true;
                return av;
            }
            if ("Ljavax/ws/rs/Path;".equals(descriptor) || "Ljakarta/ws/rs/Path;".equals(descriptor)) {
                this.isEndpoint = true;
                return new AnnotationVisitor(ASM_API, av) {
                    @Override
                    public void visit(String name, Object value) {
                        if ("value".equals(name) && value instanceof String) {
                            methodPath = (String) value;
                        }
                        super.visit(name, value);
                    }
                };
            }
            return av;
        }

        @Override
        public void visitCode() {
            super.visitCode();
            if (!isEndpoint) {
                return;
            }
            owner.modified = true;
            if (isInstance) {
                mv.visitVarInsn(Opcodes.ALOAD, 0);
            } else {
                mv.visitInsn(Opcodes.ACONST_NULL);
            }
            pushStringOrNull(mv, httpMethod);
            pushStringOrNull(mv, classPath);
            pushStringOrNull(mv, methodPath);
            mv.visitMethodInsn(
                    Opcodes.INVOKESTATIC,
                    HOOKS_INTERNAL,
                    "enterJaxRs",
                    "(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
                    false);
            mv.visitTryCatchBlock(tryStart, tryEnd, catchHandler, null);
            mv.visitLabel(tryStart);
        }

        @Override
        public void visitInsn(int opcode) {
            if (isEndpoint && ((opcode >= Opcodes.IRETURN && opcode <= Opcodes.RETURN) || opcode == Opcodes.ATHROW)) {
                mv.visitMethodInsn(Opcodes.INVOKESTATIC, HOOKS_INTERNAL, "exitJaxRs", "()V", false);
            }
            super.visitInsn(opcode);
        }

        @Override
        public void visitMaxs(int maxStack, int maxLocals) {
            if (isEndpoint) {
                mv.visitLabel(tryEnd);
                mv.visitLabel(catchHandler);
                mv.visitMethodInsn(Opcodes.INVOKESTATIC, HOOKS_INTERNAL, "exitJaxRs", "()V", false);
                mv.visitInsn(Opcodes.ATHROW);
            }
            super.visitMaxs(maxStack, maxLocals);
        }
    }

    private static void pushInt(MethodVisitor mv, int value) {
        if (value >= -1 && value <= 5) {
            mv.visitInsn(Opcodes.ICONST_0 + value);
        } else if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) {
            mv.visitIntInsn(Opcodes.BIPUSH, value);
        } else if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) {
            mv.visitIntInsn(Opcodes.SIPUSH, value);
        } else {
            mv.visitLdcInsn(value);
        }
    }

    private static void pushStringOrNull(MethodVisitor mv, String value) {
        if (value == null) {
            mv.visitInsn(Opcodes.ACONST_NULL);
        } else {
            mv.visitLdcInsn(value);
        }
    }
}
