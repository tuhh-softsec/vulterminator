package de.tuhh.e22.vulterminator.utils;

import com.github.kwart.jd.JavaDecompiler;
import com.github.kwart.jd.input.JDInput;
import com.github.kwart.jd.input.ZipFileInput;
import com.github.kwart.jd.options.DecompilerOptions;
import com.github.kwart.jd.output.DirOutput;
import com.github.kwart.jd.output.JDOutput;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class JDUtils {

    public static List<String> decompileLibs(List<String> libPaths) {
        File root = new File("/tmp/VulTerminator-libs");
        if (!root.exists()) {
            root.mkdirs();
        }

        List<String> outputPaths = new ArrayList<>();

        int count = 1;
        for (String lib : libPaths) {
            JDInput input = new ZipFileInput(lib);
            File outputDir = new File(root, "lib-" + count++);
            JDOutput output = new DirOutput(outputDir);
            JavaDecompiler decompiler = new JavaDecompiler(new DecompilerOptions() {

                @Override
                public boolean isSkipResources() {
                    return true;
                }

                @Override
                public boolean isEscapeUnicodeCharacters() {
                    return false;
                }

                @Override
                public boolean isDisplayLineNumbers() {
                    return true;
                }

                @Override
                public boolean isParallelProcessingAllowed() {
                    return true;
                }
            });
            input.decompile(decompiler, output);
            outputPaths.add(outputDir.getAbsolutePath());
        }
        return outputPaths;
    }

    public static void removeDecompiledLibs() {
        try {
            ShellUtils.exec(Collections.singletonList("rm -rf /tmp/VulTerminator-libs"), "/tmp");
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }
}
