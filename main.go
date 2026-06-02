package main

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"flag"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/crypto/blowfish"
	"golang.org/x/sys/windows/registry"
)

type Config struct {
	Type     string
	Host     string
	Port     string
	Username string
	Password string
	Cleanup  bool
}

var config = &Config{}
var registryPath string

func main() {
	// 解析命令行参数
	flag.StringVar(&config.Type, "type", "", "Type of Database, only support mysql/oracle/sqlite/dameng for now")
	flag.StringVar(&config.Host, "host", "", "Host")
	flag.StringVar(&config.Port, "port", "", "Port")
	flag.StringVar(&config.Username, "username", "", "Username")
	flag.StringVar(&config.Password, "password", "", "Password")
	flag.BoolVar(&config.Cleanup, "cleanup", true, "Cleanup registry after Navicat exit")
	flag.Parse()

	// 验证参数
	if config.Host == "" || config.Port == "" || config.Username == "" || config.Password == "" {
		flag.Usage()
		return
	}

	// 生成注册表路径
	if err := initRegistryPath(config); err != nil {
		log.Fatalf("Failed to init registry path: %v", err)
		return
	}

	// 写入注册表
	if err := SetupRegistry(config); err != nil {
		log.Fatalf("Failed to setup registry: %v", err)
		return
	}
	log.Println("Registry configured successfully")

	// 启动 Navicat
	if err := LaunchNavicat(); err != nil {
		log.Fatalf("Failed to launch Navicat: %v", err)
		return
	}
	log.Println("Navicat launched successfully")

	// 清理注册表
	if err := CleanupRegistry(config); err != nil {
		log.Fatalf("Failed to cleanup registry: %v", err)
		return
	}
	log.Println("Registry cleaned successfully")
}

func xorBytes(a []byte, b []byte) []byte {
	result := make([]byte, len(a))
	for i := 0; i < len(a); i++ {
		result[i] = a[i] ^ b[i]
	}
	return result
}

func encryptPassword(password string) (string, error) {
	key := sha1.Sum([]byte("3DC5CA39"))
	iv, err := hex.DecodeString("D9C7C3C8870D64BD")
	if err != nil {
		return "", err
	}
	passwordBytes := []byte(password)
	blockSize := 8

	// 创建Blowfish cipher
	block, err := blowfish.NewCipher(key[:])
	if err != nil {
		return "", err
	}

	var result strings.Builder
	currentVector := make([]byte, len(iv))
	copy(currentVector, iv)

	// 处理完整的8字节块
	round := len(passwordBytes) / blockSize
	for i := 0; i < round; i++ {
		plainBlock := passwordBytes[i*blockSize : (i+1)*blockSize]
		xorBlock := xorBytes(plainBlock, currentVector)
		encryptedBlock := make([]byte, blockSize)
		block.Encrypt(encryptedBlock, xorBlock)
		currentVector = xorBytes(currentVector, encryptedBlock)
		result.WriteString(strings.ToUpper(hex.EncodeToString(encryptedBlock)))
	}

	// 处理剩余字节(流密码模式)
	left := len(passwordBytes) % blockSize
	if left > 0 {
		keystream := make([]byte, blockSize)
		block.Encrypt(keystream, currentVector)
		lastBlock := passwordBytes[len(passwordBytes)-left:]
		encryptedLast := xorBytes(lastBlock, keystream[:left])
		result.WriteString(strings.ToUpper(hex.EncodeToString(encryptedLast)))
	}

	return result.String(), nil
}

func initRegistryPath(config *Config) error {
	// 获取项名称
	var productName string
	switch config.Type {
	case "mysql":
		productName = "Navicat"
	case "oracle":
		productName = "NavicatOra"
	case "sqlite":
		productName = "NavicatSQLite"
	case "dameng":
		productName = "NavicatDAMENG"
	default:
		return errors.New("unsupported database type: " + config.Type)
	}
	// 生成服务名称
	serverName := config.Type + "@" + config.Host
	// 组装注册表路径
	registryPath = `Software\PremiumSoft\` + productName + `\Servers` + `\` + serverName
	// 成功
	return nil
}

func SetupRegistry(config *Config) error {
	// 自动连接
	autoConnect := uint32(1)
	// 主机
	host := config.Host
	// 端口
	i, err := strconv.Atoi(config.Port)
	if err != nil {
		return err
	}
	port := uint32(i)
	// 用户名
	username := config.Username
	// 密码
	password, err := encryptPassword(config.Password)
	if err != nil {
		return err
	}
	// 创建/打开注册表
	key, _, err := registry.CreateKey(registry.CURRENT_USER, registryPath, registry.ALL_ACCESS)
	if err != nil {
		return err
	}
	defer key.Close()
	// 更新值
	_ = key.SetDWordValue("AutoConnect", autoConnect)
	_ = key.SetStringValue("Host", host)
	_ = key.SetDWordValue("Port", port)
	_ = key.SetStringValue("UserName", username)
	_ = key.SetStringValue("Pwd", password)
	// 成功
	return nil
}

func LaunchNavicat() error {
	cwd := filepath.Dir(os.Args[0])
	err := exec.Command(filepath.Join(cwd, "navicat.exe")).Run()
	if err != nil {
		return err
	}
	return nil
}

func CleanupRegistry(config *Config) error {
	if config.Cleanup {
		return registry.DeleteKey(registry.CURRENT_USER, registryPath)
	} else {
		key, _, err := registry.CreateKey(registry.CURRENT_USER, registryPath, registry.ALL_ACCESS)
		if err != nil {
			return err
		}
		defer key.Close()
		err = key.SetDWordValue("AutoConnect", 0)
		if err != nil {
			return err
		}
		return nil
	}
}
