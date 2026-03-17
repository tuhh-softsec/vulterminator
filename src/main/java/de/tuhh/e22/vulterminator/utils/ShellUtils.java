package de.tuhh.e22.vulterminator.utils;

import java.io.*;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.*;

public class ShellUtils {

    private static final UUID UUID_GENERATOR = UUID.randomUUID();

    public static String exec(List<String> asList, String buggyProject) throws IOException {
        return exec(asList, buggyProject, null);
    }

    public static String execPython(String args) throws IOException {
        args = String.format("source %s;python %s", DataStore.VUL_TERMINATOR_VENV, args);
        return exec(Collections.singletonList(args), UUID_GENERATOR.toString(), null).trim();
    }

    public static String execUniXCoderSingleMaskRepair(String inputCode) throws IOException {
        String args = String.format("source %s; cd %s; python ./single_mask_repair.py -i %s",
                DataStore.VUL_TERMINATOR_VENV, DataStore.UNIXCODER_ROOT, inputCode);
        return exec(Collections.singletonList(args), UUID_GENERATOR.toString(), DataStore.VULTERMINATOR_ROOT).trim();
    }

    public static String execUniXCoderMultipleMaskRepair(String inputCode) throws IOException {
        String args = String.format("source %s; cd %s; python ./multiple_mask_repair.py -i %s",
                DataStore.VUL_TERMINATOR_VENV, DataStore.UNIXCODER_ROOT, inputCode);
        return exec(Collections.singletonList(args), UUID_GENERATOR.toString(), DataStore.VULTERMINATOR_ROOT).trim();
    }

    public static String execVul4JCmd(String cmd) throws IOException {
        cmd = String.format("source %s;%s", DataStore.VUL4J_VENV, cmd);
        return exec(Collections.singletonList(cmd), UUID_GENERATOR.toString(), null);
    }

    public static String exec(List<String> asList, String buggyProject, String execDir) throws IOException {
        String fileName;
        StringBuilder cmd;
        fileName = DataStore.TEMP_FILES_PATH + buggyProject + ".sh";
        cmd = new StringBuilder("bash " + fileName);

        File batFile = new File(fileName);
        if (!batFile.exists()) {
            if (!batFile.getParentFile().exists()) {
                batFile.getParentFile().mkdirs();
            }
            boolean result = batFile.createNewFile();
            if (!result) {
                throw new IOException("Cannot Create bat file:" + fileName);
            }
        }
        FileOutputStream outputStream = null;
        try {
            outputStream = new FileOutputStream(batFile);
            if (execDir != null) {
                outputStream.write("cd ".getBytes());
                outputStream.write((execDir + ";").getBytes());
            }

            for (String arg : asList) {
                outputStream.write(arg.getBytes());
            }
        } catch (IOException e) {
            if (outputStream != null) {
                outputStream.close();
            }
        }
        batFile.deleteOnExit();
        Process process = Runtime.getRuntime().exec(cmd.toString());

        String results = ShellUtils.getShellOut(process);
        batFile.delete();
        return results;
    }

    private static String getShellOut(Process process) {
        ExecutorService service = Executors.newSingleThreadExecutor();
        Future<String> future = service.submit(new ReadShellProcess(process));
        String returnString = "";
        try {
            returnString = future.get(DataStore.SHELL_RUN_TIMEOUT, TimeUnit.SECONDS);
        } catch (InterruptedException | TimeoutException | ExecutionException e) {
            future.cancel(true);
            shutdownProcess(service, process);
            return "";
        } finally {
            shutdownProcess(service, process);
        }
        return returnString;
    }

    private static void shutdownProcess(ExecutorService service, Process process) {
        service.shutdownNow();
        try {
            process.getErrorStream().close();
            process.getInputStream().close();
            process.getOutputStream().close();
        } catch (IOException e) {
            e.printStackTrace();
        }
        process.destroy();
    }
}

class ReadShellProcess implements Callable<String> {
    public Process process;

    public ReadShellProcess(Process p) {
        this.process = p;
    }

    public synchronized String call() {
        StringBuilder sb = new StringBuilder();
        BufferedInputStream in = null;
        BufferedReader br = null;
        try {
            String s;
            in = new BufferedInputStream(process.getInputStream());
            br = new BufferedReader(new InputStreamReader(in));
            while ((s = br.readLine()) != null && s.length() != 0) {
                if (sb.length() < 1000000) {
                    if (Thread.interrupted()) {
                        return sb.toString();
                    }
                    sb.append(System.getProperty("line.separator"));
                    sb.append(s);
                }
            }
            in = new BufferedInputStream(process.getErrorStream());
            br = new BufferedReader(new InputStreamReader(in));
            while ((s = br.readLine()) != null && s.length() != 0) {
                if (Thread.interrupted()) {
                    return sb.toString();
                }
                if (sb.length() < 1000000) {
                    sb.append(System.getProperty("line.separator"));
                    sb.append(s);
                }
            }
        } catch (IOException e) {
            e.printStackTrace();
        } finally {
            if (br != null) {
                try {
                    br.close();
                } catch (IOException e) {
                }
            }
            if (in != null) {
                try {
                    in.close();
                } catch (IOException e) {
                }
            }
            process.destroy();
        }
//        FileHelper.outputToFile("shell_running.log", sb, true);
        return sb.toString();
    }
}

class ProcessWithTimeout extends Thread {
    private Process m_process;
    private int m_exitCode = Integer.MIN_VALUE;

    public ProcessWithTimeout(Process p_process) {
        m_process = p_process;
    }

    public int waitForProcess(int p_timeoutMilliseconds) {
        this.start();

        try {
            this.join(p_timeoutMilliseconds);
        } catch (InterruptedException e) {
            m_exitCode = -1402;
            this.interrupt();
        }

        m_process.destroy();

        return m_exitCode;
    }

    @Override
    public void run() {
        try {
            m_exitCode = m_process.waitFor();
        } catch (InterruptedException ignore) {
            m_exitCode = -1402;
            this.m_process.destroy();
        } catch (Exception ex) {
            // Unexpected exception
            m_exitCode = -1402;
            this.m_process.destroy();
        }
    }
}

class StreamReaderThread extends Thread {

    private BufferedReader reader;
    private List<String> output;

    private boolean isStreamExceptional;

    public StreamReaderThread(InputStream stream) {
        this.reader = new BufferedReader(new InputStreamReader(stream));
        this.output = new ArrayList<String>();
        isStreamExceptional = false;
    }

    public List<String> getOutput() throws InterruptedException {
        return this.output;
    }

    public boolean isStreamExceptional() {
        return this.isStreamExceptional;
    }

    @Override
    public void run() {
        try {
            /* Read the output from the stream. */
            String o = null;
            while ((o = this.reader.readLine()) != null) {
                output.add(o.trim());
            }
        } catch (IOException e) {
            isStreamExceptional = true;
            e.printStackTrace();
        }
    }

}