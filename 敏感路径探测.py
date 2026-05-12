print('''\033[31m
   ,--,                                             ,----,                     
,---.'|                     ,---._                ,/   .`|                     
|   | :                   .-- -.' \             ,`   .'  :           ,----..   
:   : |                   |    |   :          ;    ;     /          /   /   \  
|   ' :                   :    ;   |        .'___,/    ,'          |   :     : 
;   ; '                   :        |        |    :     |           .   |  ;. / 
'   | |__                 |    :   :        ;    |.';  ;           .   ; /--`  
|   | :.'|                :                 `----'  |  |           ;   | ;     
'   :    ;                |    ;   |            '   :  ;           |   : |     
|   |  ./             ___ l                     |   |  '           .   | '___  
;   : ;             /    /\    J   :            '   :  |           '   ; : .'| 
|   ,/             /  ../  `..-    ,            ;   |.'            '   | '/  : 
'---'              \    \         ;             '---'              |   :    /  
                    \    \      ,'                                  \   \ .'   
                     "---....--'                                     `---`     
                                                                               
\033[0m\033[32m[*]敏感路径探测 \n[*]最好输入根域名\n\033[31m[*]雪山盟                                                                                           
\033[0m''')
import os
import time
import re
import requests

os.makedirs('漏洞发现',exist_ok=True)
# 1、实现对用户输入的URL进行检测，格式是否有误
#
#
#
# 2、对用户输入的URL进行自备字典里面的路径进行拼接
#
#
#
# 3、对拼接后的URL发起请求
#
#
#
# 4、返回请求的状态码
#
#
# 5、若请求有效则说明该URL可能存在的漏洞
#
#
#
# 6、对有效请求的URL进行分类保存

while True:
    url=input('请输入检测URL:')

    if not re.match(r'https?://[\w./-]+', url):
        print('URL格式有误，请输入正确的URL格式')
        continue
    current_dir = os.path.dirname(os.path.abspath(__file__))  # 获取文件所在位置
    #从URL提取域名并创建文件夹
    domain = re.sub(r'^https?://', '', url).split('/')[0]
    target_dir = os.path.join(current_dir, '漏洞发现', domain)
    os.makedirs(target_dir, exist_ok=True)
    #print(f'[*] 结果将保存到: 漏洞发现/{domain}/')

    #current_dir = os.path.dirname(os.path.abspath(__file__))#获取文件所在位置

    file_name = os.path.join(current_dir, '文件名.txt')#在同级目录下找到文件名.txt 文件并赋值给file_name,相当于此时变量file_name就是文件名.txt
    with open(file_name, 'r', encoding='utf-8') as f:#参数r读取文件名.txt中的内容并赋值给f
        file_name1 = f.readlines()#按行读取文件中的内容，并赋值给file_name1
    for name1 in file_name1:#遍历file_name1(最开始的文件名.txt中的内容)中的内容每次结果赋值给name1
        name1 = name1.strip()
        #print(name1)
        fenlei_1 = os.path.join(current_dir, f'敏感文件分类/{name1}')
        with open(fenlei_1, 'r', encoding='utf-8') as f:
            fenlei_a = f.readlines()
            #print(fenlei_a)
        for fenlei_b in fenlei_a:
            url_1 = f'{url}{fenlei_b}'
            #print(url_1)
            #print(fenlei_b)
            headers = {
                'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36 Edg/147.0.0.0'
            }

            try:
                response = requests.get(url_1, headers=headers,timeout=2.5)
                response.encoding='utf-8'
                status_code = response.status_code
                print(f'响应码：{status_code}--->标题：{re.findall("<title>(.*?)</title>",response.text)[0]}--->{url_1}')
                if status_code == 200 or status_code == 401 or status_code == 403:
                    #name2 = print(file_name1)
                    #with open(f'漏洞发现/{name1}', 'a', encoding='utf-8') as f:
                    result_file = os.path.join(target_dir, name1)
                    with open(result_file, 'a', encoding='utf-8') as f:
                        f.write(f'状态码：{status_code}--->标题：{re.findall("<title>(.*?)</title>",response.text)[0]}--->{url_1}' + '\n')
            except:
                print(f'目标死亡{url_1}')

