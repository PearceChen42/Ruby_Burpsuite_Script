#!/usr/bin/env ruby
# 自动化扫描脚本 - target.com网络扫描
# 需要提前安装: amass, nuclei, httpx, 以及Burp Suite Professional

require 'open3'
require 'fileutils'
require 'json'
require 'time'

class AutomatedScanner
  def initialize(domain)
    @domain = domain
    @timestamp = Time.now.strftime("%Y%m%d_%H%M%S")
    @output_dir = "scans/#{@domain}_#{@timestamp}"
    FileUtils.mkdir_p(@output_dir)
  end

  # 运行Amass进行子域名枚举
  def run_amass
    puts "[+] 运行Amass进行子域名枚举..."
    amass_output = "#{@output_dir}/amass_results.txt"
   
    command = "amass enum -d #{@domain} -o #{amass_output}"
    stdout, stderr, status = Open3.capture3(command)
   
    if status.success?
      puts "[+] Amass完成，结果保存至: #{amass_output}"
      return amass_output
    else
      puts "[-] Amass执行出错: #{stderr}"
      return nil
    end
  end

  # 使用HTTPX进行HTTP探测
  def run_httpx(domains_file)
    puts "[+] 运行HTTPX进行HTTP探测..."
    httpx_output = "#{@output_dir}/httpx_results.json"
   
    command = "httpx -l #{domains_file} -json -o #{httpx_output} -title -status-code -tech-detect"
    stdout, stderr, status = Open3.capture3(command)
   
    if status.success?
      puts "[+] HTTPX完成，结果保存至: #{httpx_output}"
      return httpx_output
    else
      puts "[-] HTTPX执行出错: #{stderr}"
      return nil
    end
  end

  # 运行Nuclei进行漏洞扫描
  def run_nuclei(domains_file)
    puts "[+] 运行Nuclei进行漏洞扫描..."
    nuclei_output = "#{@output_dir}/nuclei_results.txt"
   
    command = "nuclei -l #{domains_file} -t cves/ -t vulnerabilities/ -t exposures/ -o #{nuclei_output}"
    stdout, stderr, status = Open3.capture3(command)
   
    if status.success?
      puts "[+] Nuclei完成，结果保存至: #{nuclei_output}"
      return nuclei_output
    else
      puts "[-] Nuclei执行出错: #{stderr}"
      return nil
    end
  end

  # 生成Burp Suite配置和目标文件
  def prepare_burp_targets(httpx_results)
    puts "[+] 准备Burp Suite目标文件..."
    burp_targets = "#{@output_dir}/burp_targets.json"
   
    # 从HTTPX结果中提取URL
    targets = []
    File.readlines(httpx_results).each do |line|
      begin
        data = JSON.parse(line.strip)
        targets << { "url" => data["url"] } if data["url"]
      rescue JSON::ParserError
        next
      end
    end
   
    # 生成Burp兼容的目标范围文件
    burp_config = {
      "target" => {
        "scope" => {
          "include" => targets.uniq { |t| t["url"] }
        }
      }
    }
   
    File.write(burp_targets, JSON.pretty_generate(burp_config))
    puts "[+] Burp目标文件已保存: #{burp_targets}"
   
    return burp_targets
  end

  # 生成Burp Suite自动化扫描脚本
  def generate_burp_script(burp_targets)
    puts "[+] 生成Burp Suite自动化脚本..."
    burp_script = "#{@output_dir}/burp_automation.py"
   
    script_content = <<~PYTHON
    # Burp Suite自动化Python脚本
    from burp import IBurpExtender, IScannerCheck, IScanIssue
    import java.io.PrintWriter
    import json
   
    class BurpExtender(IBurpExtender):
        def registerExtenderCallbacks(self, callbacks):
            self._callbacks = callbacks
            self._helpers = callbacks.getHelpers()
            callbacks.setExtensionName("Automated Scanner")
           
            # 加载目标范围
            with open("#{burp_targets}", "r") as f:
                config = json.load(f)
           
            # 设置目标范围
            for target in config["target"]["scope"]["include"]:
                url = target["url"]
                callbacks.includeInScope(self._helpers.buildHttpService(url, 80, "http"))
                callbacks.includeInScope(self._helpers.buildHttpService(url, 443, "https"))
           
            # 启动主动扫描
            callbacks.activateScanAudit("Automated scan for #{@domain}")
           
            self._stdout = java.io.PrintWriter(callbacks.getStdout(), True)
            self._stdout.println("Burp自动化扫描已启动")
    PYTHON
   
    File.write(burp_script, script_content)
    puts "[+] Burp自动化脚本已保存: #{burp_script}"
   
    return burp_script
  end

  # 生成扫描报告
  def generate_report(amass_results, httpx_results, nuclei_results)
    puts "[+] 生成扫描报告..."
    report_file = "#{@output_dir}/scan_report.md"
   
    # 统计信息
    domain_count = File.exist?(amass_results) ? File.readlines(amass_results).size : 0
    http_count = File.exist?(httpx_results) ? File.readlines(httpx_results).size : 0
   
    # 读取Nuclei发现的漏洞
    vulnerabilities = []
    if File.exist?(nuclei_results)
      File.readlines(nuclei_results).each do |line|
        vulnerabilities << line.strip if line.include?("[")
      end
    end
   
    report_content = <<~MARKDOWN
    # 安全扫描报告: #{@domain}
   
    ## 扫描概览
    - 扫描时间: #{Time.now}
    - 目标域名: #{@domain}
    - 发现子域名: #{domain_count}
    - 活跃HTTP服务: #{http_count}
    - 发现漏洞: #{vulnerabilities.size}
   
    ## 子域名发现
    Amass发现的子域名列表:
   
    ```
    #{File.exist?(amass_results) ? File.read(amass_results) : "无结果"}
    ```
   
    ## 漏洞扫描结果
    Nuclei发现的潜在漏洞:
   
    #{vulnerabilities.empty? ? "未发现漏洞" : vulnerabilities.join("\n")}
   
    ## 后续步骤
    1. 使用Burp Suite Professional进行深入测试
    2. 手动验证所有发现的潜在漏洞
    3. 检查敏感信息泄露
    4. 进行身份验证和授权测试
   
    MARKDOWN
   
    File.write(report_file, report_content)
    puts "[+] 扫描报告已保存: #{report_file}"
  end

  # 执行完整扫描流程
  def run_full_scan
    puts "[*] 开始对 #{@domain} 进行自动化扫描"
   
    # 1. 子域名枚举
    amass_results = run_amass
    return unless amass_results
   
    # 2. HTTP服务探测
    httpx_results = run_httpx(amass_results)
    return unless httpx_results
   
    # 3. 漏洞扫描
    nuclei_results = run_nuclei(amass_results)
   
    # 4. 准备Burp Suite配置
    burp_targets = prepare_burp_targets(httpx_results)
    generate_burp_script(burp_targets)
   
    # 5. 生成报告
    generate_report(amass_results, httpx_results, nuclei_results)
   
    puts "[+] 扫描完成! 所有结果保存在: #{@output_dir}"
    puts "[!] 请使用Burp Suite Professional加载 #{@output_dir}/burp_automation.py 进行深入测试"
  end
end

# 主程序
if ARGV.empty?
  puts "用法: ruby scanner.rb <域名>"
  exit 1
end

domain = ARGV[0]
scanner = AutomatedScanner.new(domain)
scanner.run_full_scan

# 1. 确保已安装所有必需工具：
#    · Ruby
#    · Amass (brew install amass 或从GitHub安装)
#    · Nuclei (go install -v github.com/projectdiscovery/nuclei/v2/cmd/nuclei@latest)
#    · HTTPX (go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest)
#    · Burp Suite Professional (用于深入测试)
# 2. 运行扫描：
#    ```bash
#    ruby scanner.rb target.com
#    ```
# 3. 扫描完成后，使用Burp Suite Professional加载生成的Python脚本进行深入测试。
