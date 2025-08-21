#!/usr/bin/env ruby
# -*- coding: utf-8 -*-
# 自动化漏洞扫描脚本
# Use: ruby automate_scan.rb target.com
# need: burpsuite_pro and go1.25 httpx and nuclei v2.9 jdk8.0.202
## 安装 Subfinder
# go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# # 安装 HTTPX
# go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

# # 安装 Nuclei
# go install -v github.com/projectdiscovery/nuclei/v2/cmd/nuclei@latest

# # 安装 Ruby 依赖 (本脚本不需要额外 gem)
# ```

# 2. 配置 Burp Suite

# 1. 打开 Burp Suite
# 2. 进入 "Proxy" -> "Options" 选项卡
# 3. 确保代理运行在 127.0.0.1:8080
# 4. 如果需要拦截 HTTPS 流量，确保已安装 Burp 的 CA 证书

# 3. 运行脚本

# ```bash
# chmod +x automate_scan.rb
# ./automate_scan.rb target.com
# ```

# 脚本功能说明

# 1. 子域名发现：使用 Subfinder 发现目标的所有子域名
# 2. 存活检测：使用 HTTPX 检测哪些子域名是存活的
# 3. 漏洞扫描：使用 Nuclei 通过 Burp Suite 代理进行漏洞扫描
# 4. 报告生成：生成 Markdown 格式的详细扫描报告 
# #

require 'open3'
require 'fileutils'
require 'json'
require 'time'

class AutomatedScanner
  def initialize(domain)
    @domain = domain
    @timestamp = Time.now.strftime("%Y%m%d_%H%M%S")
    @output_dir = "scans/#{@domain}_#{@timestamp}"
    @subdomains_file = "#{@output_dir}/subdomains.txt"
    @alive_domains_file = "#{@output_dir}/alive_domains.txt"
    @nuclei_results_file = "#{@output_dir}/nuclei_results.json"
   
    # 创建输出目录
    FileUtils.mkdir_p(@output_dir)
  end

  # 执行命令并处理输出
  def run_command(cmd, description)
    puts "[+] #{description}"
    puts " Command: #{cmd}"
   
    stdout, stderr, status = Open3.capture3(cmd)
   
    if status.success?
      puts " ✅ 成功完成"
      return stdout
    else
      puts " ❌ 失败: #{stderr}"
      return nil
    end
  end

  # 子域名发现 - 使用 Subfinder
  def find_subdomains
    cmd = "subfinder -d #{@domain} -silent -o #{@subdomains_file}"
    run_command(cmd, "使用 Subfinder 发现子域名")
   
    # 读取并显示发现的子域名数量
    if File.exist?(@subdomains_file)
      count = File.read(@subdomains_file).lines.count
      puts " 发现 #{count} 个子域名"
    end
  end

  # HTTP 探测 - 使用 HTTPX
  def probe_http
    cmd = "httpx -l #{@subdomains_file} -silent -o #{@alive_domains_file}"
    run_command(cmd, "使用 HTTPX 探测存活的域名")
   
    # 读取并显示存活的域名数量
    if File.exist?(@alive_domains_file)
      count = File.read(@alive_domains_file).lines.count
      puts " 发现 #{count} 个存活的域名"
    end
  end

  # 漏洞扫描 - 使用 Nuclei
  def run_nuclei_scan
    # 通过 Burp Suite 代理运行 Nuclei (确保 Burp 正在运行并监听 8080 端口)
    cmd = "nuclei -l #{@alive_domains_file} -p http://127.0.0.1:8080 -j -o #{@nuclei_results_file}"
    run_command(cmd, "使用 Nuclei 进行漏洞扫描 (通过 Burp 代理)")
   
    # 解析并显示扫描结果
    if File.exist?(@nuclei_results_file)
      vuln_count = 0
      severity_counts = { "info" => 0, "low" => 0, "medium" => 0, "high" => 0, "critical" => 0 }
     
      File.foreach(@nuclei_results_file) do |line|
        begin
          result = JSON.parse(line.strip)
          vuln_count += 1
          severity = result["info"]["severity"].downcase
          severity_counts[severity] += 1 if severity_counts.key?(severity)
         
          # 显示高危漏洞
          if ["high", "critical"].include?(severity)
            puts " ⚠️ 发现高危漏洞: #{result['info']['name']}"
            puts " 目标: #{result['host']}"
            puts " 严重性: #{severity}"
          end
        rescue JSON::ParserError
          # 忽略解析错误
        end
      end
     
      puts " 📊 扫描完成: 共发现 #{vuln_count} 个漏洞"
      puts " 严重程度分布: #{severity_counts}"
    end
  end

  # 生成报告
  def generate_report
    report_file = "#{@output_dir}/scan_report.md"
   
    File.open(report_file, 'w') do |f|
      f.puts "# 安全扫描报告"
      f.puts "**目标域名**: #{@domain}"
      f.puts "**扫描时间**: #{Time.now}"
      f.puts ""
     
      # 子域名统计
      if File.exist?(@subdomains_file)
        subdomain_count = File.read(@subdomains_file).lines.count
        f.puts "## 子域名发现"
        f.puts "共发现 #{subdomain_count} 个子域名"
        f.puts ""
      end
     
      # 存活域名统计
      if File.exist?(@alive_domains_file)
        alive_count = File.read(@alive_domains_file).lines.count
        f.puts "## 存活域名"
        f.puts "共发现 #{alive_count} 个存活的域名"
        f.puts ""
        f.puts "```"
        f.puts File.read(@alive_domains_file)
        f.puts "```"
        f.puts ""
      end
     
      # Nuclei 扫描结果
      if File.exist?(@nuclei_results_file)
        f.puts "## 漏洞扫描结果"
       
        vulnerabilities = []
        File.foreach(@nuclei_results_file) do |line|
          begin
            vulnerabilities << JSON.parse(line.strip)
          rescue JSON::ParserError
            # 忽略解析错误
          end
        end
       
        # 按严重性分组
        grouped_vulns = vulnerabilities.group_by { |v| v.dig("info", "severity") || "unknown" }
       
        grouped_vulns.each do |severity, vulns|
          f.puts "### #{severity.capitalize} 严重性漏洞 (#{vulns.count})"
         
          vulns.each do |vuln|
            f.puts "#### #{vuln.dig('info', 'name')}"
            f.puts "- **目标**: #{vuln['host']}"
            f.puts "- **模板**: #{vuln.dig('template')}"
            f.puts "- **匹配器**: #{vuln.dig('matcher-name')}"
            f.puts "- **描述**: #{vuln.dig('info', 'description')}"
           
            if vuln.dig('info', 'reference')
              f.puts "- **参考**: #{vuln.dig('info', 'reference').join(', ')}"
            end
           
            f.puts ""
          end
        end
      end
    end
   
    puts "[+] 报告已生成: #{report_file}"
  end

  # 执行完整扫描流程
  def run_full_scan
    puts "🔍 开始对 #{@domain} 进行自动化安全扫描"
    puts "=" * 60
   
    find_subdomains
    probe_http
    run_nuclei_scan
    generate_report
   
    puts ""
    puts "✅ 扫描完成! 结果保存在 #{@output_dir} 目录中"
  end
end

# 主程序
if ARGV.length != 1
  puts "使用方法: #{$0} <域名>"
  exit 1
end

domain = ARGV[0]
scanner = AutomatedScanner.new(domain)
scanner.run_full_scan