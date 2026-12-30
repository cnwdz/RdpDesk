using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text;
using System.Windows;

namespace RdpDesk
{
    // One process hosts one main window. Dialogs and workers share its current language.
    internal static class Ui
    {
        private static readonly string[] Codes={"zh-CN","zh-TW","en"};
        private static readonly List<string[]> Rows=new List<string[]>();
        private static readonly Dictionary<string,string[]> Texts=new Dictionary<string,string[]>(StringComparer.Ordinal);
        private static volatile int index;
        internal static int Index {get{return index;}}
        static Ui()
        {
            using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("Languages.tsv"))
            using(var reader=new StreamReader(stream,Encoding.UTF8))
            {
                string line;
                while((line=reader.ReadLine())!=null)
                {
                    if(line.Length==0)continue;
                    var values=line.Replace("\\n","\n").Split('\t');
                    if(values.Length!=Codes.Length)throw new InvalidDataException("Invalid language table");
                    Rows.Add(values);
                    Texts.Add(values[0],values);
                }
            }
        }
        internal static string T(string key)
        {
            string[] values;
            return key!=null && Texts.TryGetValue(key,out values)?values[index]:key;
        }
        internal static void Apply(Window window)
        {
            window.Language=System.Windows.Markup.XmlLanguage.GetLanguage(Codes[index]);
            for(int n=0;n<Rows.Count;n++)window.Resources["Ui"+n]=Rows[n][index];
        }
        internal static void Load(string file)
        {
            int choice=0;
            try
            {
                var code=File.ReadAllText(file).Trim();
                choice=Math.Max(0,Array.IndexOf(Codes,code));
            }
            catch(IOException){}
            catch(UnauthorizedAccessException){}
            index=choice;
        }
        internal static bool Select(string file,int choice)
        {
            if(choice<0 || choice>=Codes.Length)return false;
            index=choice;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(file));
                File.WriteAllText(file,Codes[choice]);
                return true;
            }
            catch(IOException){return false;}
            catch(UnauthorizedAccessException){return false;}
        }
        // Translate only labels and status text emitted by this app. Never pass editable
        // fields, IP addresses, stored rules or user credentials through this function.
        internal static string Relabel(string value,int oldIndex)
        {
            if(string.IsNullOrEmpty(value))return value;
            foreach(var row in Rows)if(row[oldIndex]==value)return row[index];
            return value;
        }
    }
}
