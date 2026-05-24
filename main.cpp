#include "PCFG.h"
#include <chrono>
#include <fstream>
#include "md5.h"
#include <iomanip>
#include <unordered_set>
#include <vector>      
#include <cstring>    
#include <sys/stat.h> 
using namespace std;
using namespace chrono;

// 编译指令如下
// g++ main.cpp train.cpp guessing.cpp md5.cpp -o main
// g++ main.cpp train.cpp guessing.cpp md5.cpp -o main -O1
// g++ -pthread main.cpp train.cpp guessing.cpp md5.cpp -o main -O2
//g++ -fopenmp main.cpp train.cpp guessing.cpp md5.cpp -o main -O2
const bool VERIFY_MODE = true;
const int VERIFY_MAX_GUESSES = 1000;        
const string VERIFY_OUTPUT_PATH = "files/verify_serial.txt";
// 确保目录存在的辅助函数
void ensure_directory(const string& path) {
    size_t pos = path.find_last_of('/');
    if (pos != string::npos) {
        string dir = path.substr(0, pos);
        mkdir(dir.c_str(), 0777);   
    }
}
int main()
{
    
    double time_hash = 0;  // 用于MD5哈希的时间
    double time_guess = 0; // 哈希和猜测的总时长
    double time_train = 0; // 模型训练的总时长
    PriorityQueue q;
    auto start_train = system_clock::now();
    q.m.train("/guessdata/Rockyou-singleLined-full.txt");
    q.m.order();
    auto end_train = system_clock::now();
    auto duration_train = duration_cast<microseconds>(end_train - start_train);
    time_train = double(duration_train.count()) * microseconds::period::num / microseconds::period::den;

    // if (VERIFY_MODE) {
    //     q.init();
    //     ensure_directory(VERIFY_OUTPUT_PATH);
    //     ofstream out(VERIFY_OUTPUT_PATH);
    //     if (!out.is_open()) {
    //         cerr << "Error: cannot open " << VERIFY_OUTPUT_PATH << " for writing." << endl;
    //         return 1;
    //     }

    //     int generated = 0;
    //     cout << "Verification mode: generating first " << VERIFY_MAX_GUESSES << " passwords..." << endl;
    //     while (!q.priority.empty() && generated < VERIFY_MAX_GUESSES) {
    //         q.PopNext();                     // 生成一批猜测，存入 q.guesses
    //         for (const string& pw : q.guesses) {
    //             if (generated >= VERIFY_MAX_GUESSES) break;
    //             out << pw << '\n';
    //             generated++;
    //         }
    //         q.guesses.clear();               // 清空，避免下一轮重复输出
    //     }
    //     out.close();
    //     cout << "Done. " << generated << " passwords written to " << VERIFY_OUTPUT_PATH << endl;
    //     cout << "You can now compare this file with the serial version's output (e.g., files/verify_serial.txt)." << endl;
    //     return 0;
    // }
    
    // 加载一些测试数据
    unordered_set<std::string> test_set;
    ifstream test_data("/guessdata/Rockyou-singleLined-full.txt");
    int test_count=0;
    string pw;
    while(test_data>>pw)
    {   
        test_count+=1;
        test_set.insert(pw);
        if (test_count>=1000000)
        {
            break;
        }
    }
    int cracked=0;

    q.init();
    cout << "here" << endl;
    int curr_num = 0;
    auto start = system_clock::now();
    // 由于需要定期清空内存，我们在这里记录已生成的猜测总数
    int history = 0;
    // std::ofstream a("./files/results.txt");

    // 声明全局缓冲区及辅助变量
    static uint32_t hash_dummy_buffer[1000000 * 4];
    int dummy_offset = 0;

    while (!q.priority.empty())
    {
        q.PopNext();
 
        q.total_guesses = q.guesses.size();
        if (q.total_guesses - curr_num >= 100000)
        {
            cout << "Guesses generated: " <<history + q.total_guesses << endl;
            curr_num = q.total_guesses;

            // 在此处更改实验生成的猜测上限
            int generate_n=10000000;
            if (history + q.total_guesses > 10000000)
            {
                auto end = system_clock::now();
                auto duration = duration_cast<microseconds>(end - start);
                time_guess = double(duration.count()) * microseconds::period::num / microseconds::period::den;
                cout << "Guess time:" << time_guess - time_hash << "seconds"<< endl;
                cout << "Hash time:" << time_hash << "seconds"<<endl;
                cout << "Train time:" << time_train <<"seconds"<<endl;
                cout<<"Cracked:"<< cracked<<endl;
                break;
            }
        }
        // 为了避免内存超限，我们在q.guesses中口令达到一定数目时，将其中的所有口令取出并且进行哈希
        // 然后，q.guesses将会被清空。为了有效记录已经生成的口令总数，维护一个history变量来进行记录
        if (curr_num > 1000000)
        {
            auto start_hash = system_clock::now();
            bit32 state[4];

            // 声明批量处理所需的变量（原代码缺失，现补充）
            vector<string> batch;
            alignas(16) uint32_t results[16]; // 4 个口令的结果

            for (const string& pw : q.guesses)
            {
                if (test_set.find(pw) != test_set.end()) {
                    cracked+=1;
                }
                // TODO：对于SIMD实验，将这里替换成你的SIMD MD5函数
                // 长度 <= 55 字节的口令走 NEON 加速
                if (pw.length() <= 55) {
                    batch.push_back(pw);
                    if (batch.size() == 4) {
                        MD5Hash_NEON_4(batch, results);
                        // 将结果写入全局缓冲区
                        memcpy(hash_dummy_buffer + dummy_offset, results, 16 * sizeof(uint32_t));
                        dummy_offset = (dummy_offset + 16) % (sizeof(hash_dummy_buffer) / sizeof(uint32_t));
                        batch.clear();
                    }
                }
                else {
                    bit32 single_state[4];
                    MD5Hash(pw, single_state);
                    memcpy(hash_dummy_buffer + dummy_offset, single_state, 4 * sizeof(bit32));
                    dummy_offset = (dummy_offset + 4) % (sizeof(hash_dummy_buffer) / sizeof(uint32_t));
                }
            }
            // 处理尾部不足 4 个的口令
            if (!batch.empty()) {
                for (const string& remain_pw : batch) {
                    bit32 single_state[4];
                    MD5Hash(remain_pw, single_state);
                    memcpy(hash_dummy_buffer + dummy_offset, single_state, 4 * sizeof(bit32));
                    dummy_offset = (dummy_offset + 4) % (sizeof(hash_dummy_buffer) / sizeof(uint32_t));
                }
                batch.clear();
            }

            // 以下注释部分用于输出猜测和哈希，但是由于自动测试系统不太能写文件，所以这里你可以改成cout
            // a<<pw<<"\t";
            // for (int i1 = 0; i1 < 4; i1 += 1)
            // {
            //     a << std::setw(8) << std::setfill('0') << hex << state[i1];
            // }
            // a << endl;

            // 在这里对哈希所需的总时长进行计算
            auto end_hash = system_clock::now();
            auto duration = duration_cast<microseconds>(end_hash - start_hash);
            time_hash += double(duration.count()) * microseconds::period::num / microseconds::period::den;

            // 记录已经生成的口令总数
            history += curr_num;
            curr_num = 0;
            q.guesses.clear();
        }
    }
}